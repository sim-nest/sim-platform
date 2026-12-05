// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The post-gate witness: one released-error-disposed specimen per native
//! site, plus a typed pending member for the site NV12.05 cannot produce.
//!
//! Each specimen is a real failure at one branch after the native gate opened
//! (gate release, capture start, diagnostic publication), disposed of by that
//! branch and verified from the owner journals. The projection-final-image
//! site needs the projection admission, which is built from this very corpus,
//! so it is completed by the projection-boundary packet (maintainer decision
//! G5, 2026-09-24). This witness therefore carries a never-satisfied
//! `pending-projection-owner-v1` member naming that site, and never claims
//! the four-site witness. It is not a C-OP fact; it is the post-gate
//! evidence the local checker's release path needs.
//!
//! Completion is layered, never a rebinding: the projection-boundary packet
//! will derive a separate `verified-post-gate-witness-complete-v1` that binds
//! this v2 witness's identity, its own verified projection-final-image
//! specimen and the projection admission identity. It never re-admits into,
//! or rebinds, this corpus, whose identity the projection admission is built
//! from (that would reintroduce the circularity the decision avoids).

use super::{
    ContentId, Datum, NativeAcceptanceClass, OperationLocalCorpusError, Symbol,
    VerifiedNativeAcceptance, id_datum,
};
use std::collections::BTreeMap;

/// The post-gate sites whose native specimens this witness requires, in
/// witness order.
pub const NATIVE_POST_GATE_SITES: [&str; 3] =
    ["gate-release", "capture-start", "diagnostic-publication"];

/// Post-gate sites this witness names as pending, each with the owner that
/// completes it. A specimen for a pending site is refused here.
pub const PENDING_POST_GATE_SITES: [(&str, &str); 1] =
    [("projection-final-image", "projection-boundary-packet")];

const PENDING_TAG: &str = "pending-projection-owner-v1";

/// A post-gate site this witness names but does not satisfy: typed, carried in
/// the witness value, never satisfied here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingPostGateMember {
    /// The pending site.
    pub site: &'static str,
    /// The owner that completes it.
    pub owner: &'static str,
}

impl PendingPostGateMember {
    fn canonical_datum(self) -> Datum {
        Datum::Node {
            tag: Symbol::qualified("local-check", PENDING_TAG),
            fields: vec![
                (Symbol::new("site"), Datum::String(self.site.into())),
                (Symbol::new("owner"), Datum::String(self.owner.into())),
                (Symbol::new("satisfied"), Datum::Bool(false)),
            ],
        }
    }
}

fn pending() -> Vec<PendingPostGateMember> {
    PENDING_POST_GATE_SITES
        .iter()
        .map(|(site, owner)| PendingPostGateMember { site, owner })
        .collect()
}

fn pending_members(pending: &[PendingPostGateMember]) -> Datum {
    Datum::Vector(
        pending
            .iter()
            .map(|member| member.canonical_datum())
            .collect(),
    )
}

/// Exact expected post-gate specimens, frozen from verified acceptances.
#[derive(Clone, Debug)]
pub struct OperationLocalPostGateDefinition {
    members: BTreeMap<&'static str, (ContentId, ContentId)>,
    identity: ContentId,
}

impl OperationLocalPostGateDefinition {
    /// Freezes the definition from one specimen per native site; the pending
    /// sites enter the definition identity as typed never-satisfied members.
    ///
    /// # Errors
    /// Refuses a specimen that is not released-error-disposed, a specimen for
    /// a pending or unknown site, a repeated site and a missing native site.
    pub fn from_verified(
        specimens: &[&VerifiedNativeAcceptance],
    ) -> Result<Self, OperationLocalCorpusError> {
        let members = by_site(specimens.iter().copied())?
            .into_iter()
            .map(|(site, specimen)| {
                (
                    site,
                    (
                        specimen.identity().clone(),
                        specimen.operation_local_binding().identity().clone(),
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let identity = Datum::Node {
            tag: Symbol::qualified("local-check", "operation-local-post-gate-definition-v2"),
            fields: vec![
                (
                    Symbol::new("members"),
                    Datum::Vector(
                        NATIVE_POST_GATE_SITES
                            .iter()
                            .map(|site| {
                                let (acceptance, binding) = &members[site];
                                Datum::Vector(vec![
                                    Datum::String((*site).into()),
                                    id_datum(acceptance),
                                    id_datum(binding),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (Symbol::new("pending"), pending_members(&pending())),
                (Symbol::new("native-authority"), Datum::Bool(false)),
                (Symbol::new("m5-qualified"), Datum::Bool(false)),
            ],
        }
        .content_id()
        .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
        Ok(Self { members, identity })
    }

    /// Identity of this exact post-gate definition.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }
}

/// Opaque witness that every native post-gate site's real branch was
/// verified, naming each pending site as a typed never-satisfied member. It
/// never claims the four-site witness.
#[derive(Debug)]
pub struct VerifiedPostGateWitness {
    pending: Vec<PendingPostGateMember>,
    canonical: Datum,
    identity: ContentId,
}

impl VerifiedPostGateWitness {
    /// Canonical witness value; both authority flags stay false.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }

    /// Content identity of [`Self::canonical_datum`].
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// The pending members this witness carries; its canonical value is
    /// derived from them, so a consumer reads the typed members here.
    #[must_use]
    pub fn pending(&self) -> &[PendingPostGateMember] {
        &self.pending
    }

    /// Whether this witness covers all four post-gate sites. Always false:
    /// only a projection-boundary completion witness can claim four sites.
    #[must_use]
    pub fn four_site_complete(&self) -> bool {
        self.pending.is_empty()
    }
}

fn by_site<'a>(
    specimens: impl Iterator<Item = &'a VerifiedNativeAcceptance>,
) -> Result<BTreeMap<&'static str, &'a VerifiedNativeAcceptance>, OperationLocalCorpusError> {
    let mut sites = BTreeMap::new();
    for specimen in specimens {
        if specimen.class() != NativeAcceptanceClass::ReleasedErrorDisposed {
            return Err(OperationLocalCorpusError::UnsupportedRole);
        }
        let site = specimen
            .post_gate_site()
            .ok_or(OperationLocalCorpusError::UnsupportedRole)?;
        if PENDING_POST_GATE_SITES
            .iter()
            .any(|(pending, _)| *pending == site)
        {
            return Err(OperationLocalCorpusError::PendingPostGateSite(site));
        }
        if !NATIVE_POST_GATE_SITES.contains(&site) {
            return Err(OperationLocalCorpusError::UnknownPostGateSite(site));
        }
        if sites.insert(site, specimen).is_some() {
            return Err(OperationLocalCorpusError::DuplicatePostGateSite(site));
        }
    }
    if let Some(missing) = NATIVE_POST_GATE_SITES
        .iter()
        .find(|site| !sites.contains_key(*site))
    {
        return Err(OperationLocalCorpusError::MissingPostGateSite(missing));
    }
    Ok(sites)
}

/// Baseline identities the post-gate witness is bound to.
pub(super) struct PostGateBaseline<'a> {
    pub(super) corpus: &'a ContentId,
    pub(super) definition: &'a ContentId,
    pub(super) measured_images: &'a ContentId,
}

/// Admits one specimen per site and derives the witness and join members.
pub(super) fn admit(
    baseline: &PostGateBaseline<'_>,
    definition: &OperationLocalPostGateDefinition,
    specimens: &[VerifiedNativeAcceptance],
) -> Result<(VerifiedPostGateWitness, Datum), OperationLocalCorpusError> {
    let sites = by_site(specimens.iter())?;
    let mut contributors = Vec::with_capacity(NATIVE_POST_GATE_SITES.len());
    for site in NATIVE_POST_GATE_SITES {
        let specimen = sites[site];
        let binding = specimen.operation_local_binding();
        let (acceptance, frozen) = &definition.members[site];
        if specimen.identity() != acceptance || binding.identity() != frozen {
            return Err(OperationLocalCorpusError::PostGateBindingMismatch(site));
        }
        if binding.installed_images() != baseline.measured_images {
            return Err(OperationLocalCorpusError::PostGateImagesDiffer(site));
        }
        contributors.push(Datum::Node {
            tag: Symbol::qualified("local-check", "verified-post-gate-contributor-v1"),
            fields: vec![
                (Symbol::new("site"), Datum::String(site.into())),
                (Symbol::new("acceptance"), id_datum(specimen.identity())),
                (Symbol::new("binding"), id_datum(binding.identity())),
                (
                    Symbol::new("measured-images"),
                    id_datum(binding.measured_images()),
                ),
            ],
        });
    }
    let members = Datum::Vector(contributors);
    let pending = pending();
    let canonical = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-post-gate-witness-v2"),
        fields: vec![
            (Symbol::new("corpus"), id_datum(baseline.corpus)),
            (Symbol::new("definition"), id_datum(baseline.definition)),
            (
                Symbol::new("post-gate-definition"),
                id_datum(definition.identity()),
            ),
            (Symbol::new("contributors"), members.clone()),
            (Symbol::new("pending"), pending_members(&pending)),
            (
                Symbol::new("four-site-complete"),
                Datum::Bool(pending.is_empty()),
            ),
            (Symbol::new("native-authority"), Datum::Bool(false)),
            (Symbol::new("m5-qualified"), Datum::Bool(false)),
        ],
    };
    let identity = canonical
        .content_id()
        .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
    Ok((
        VerifiedPostGateWitness {
            pending,
            canonical,
            identity,
        },
        members,
    ))
}
