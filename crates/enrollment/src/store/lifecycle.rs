//! The token and name lifecycle the stores implement, as two `#[step]` machines.
//!
//! ```text
//!   token                                    name
//!
//!   Absent --mint--> Live --expire--> Expired        Free ----redeem, seed----> Held <--seed reset--+
//!      ^              |  |               |                                      |  |                |
//!      +----revoke----+  +----redeem-----|--> Spent  Deleted --redeem*, seed--> |  +--fork--> Frozen
//!      +----------------revoke-----------+              ^                       |                |
//!                                                       +--------delete---------+-----delete-----+
//! ```
//!
//! `*` only a token that opts in. One event moves both machines: a redeem that
//! succeeds takes the token to `Spent` and the name to `Held`. Each machine
//! reads the other's state as a fact.
#![expect(dead_code, reason = "a spec with no caller until the differential test")]

/// Whether the token may enroll a name whose enrollment was deleted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OptIn {
    /// `allow_deleted_name` is set.
    Allows,

    /// It is not.
    Refuses,
}

/// What the caller's `sign` closure returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Sign {
    /// A certificate.
    Signed,

    /// An error, e.g. the key does not match the invite.
    Failed,
}

/// Whether the key the event would certify is in the enrolled-key history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Key {
    /// Never enrolled, under any name.
    New,

    /// Enrolled before, under this or another name.
    Enrolled,
}

// ---------------------------------------------------------------------------
// Token
// ---------------------------------------------------------------------------

/// One site token, by identifier.
pub(super) mod token {
    use machine::{Reason, step};

    use super::{
        Key::{self, Enrolled},
        OptIn::{self, Refuses},
        Sign::{self, Failed},
        name::Name::{self, Deleted, Frozen, Held},
    };

    /// Where a token is.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Token {
        /// No row: never minted, revoked, or forfeited.
        Absent,

        /// A row, not redeemed, `expires_at` ahead of the clock.
        Live,

        /// A row, not redeemed, `expires_at` behind the clock.
        Expired,

        /// A row with `redeemed_by` set.
        Spent,
    }

    use Token::{Absent, Expired, Live, Spent};

    /// What happens to a token.
    #[derive(Clone, Copy, Debug)]
    pub(in super::super) enum Event {
        /// `mint_site_token` with this identifier.
        Mint,

        /// `redeem_and_issue` with this token's digest.
        Redeem,

        /// `revoke_site_token`.
        Revoke,

        /// The clock passes `expires_at`.
        Expire,
    }

    use Event::{Expire, Mint, Redeem, Revoke};

    /// What the rules read besides the token.
    #[derive(Clone, Copy, Debug)]
    pub(in super::super) struct Facts {
        /// The state of the name the token pins.
        pub(in super::super) name: Name,

        /// Whether the token may enroll a deleted name.
        pub(in super::super) opt_in: OptIn,

        /// Whether another token pins the same name.
        pub(in super::super) pin: Pin,

        /// Whether another token has the same digest.
        pub(in super::super) digest: Digest,

        /// Whether the minted `expires_at` is ahead of the clock.
        pub(in super::super) expiry: Expiry,

        /// Whether a mint of a held identifier repeats the held token.
        pub(in super::super) retry: Retry,

        /// What `sign` returned.
        pub(in super::super) sign: Sign,

        /// Whether the signed key was enrolled before.
        pub(in super::super) key: Key,
    }

    /// Whether another token pins the same name.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Pin {
        /// Another `Live` token pins it.
        Outstanding,

        /// None does.
        Clear,
    }

    /// Whether another token has the same digest.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Digest {
        /// Some token row holds it.
        InUse,

        /// None does.
        Unused,
    }

    /// Whether the minted `expires_at` is ahead of the clock.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Expiry {
        /// Ahead.
        Ahead,

        /// Behind: mint does not refuse it.
        Behind,
    }

    /// Whether a mint of a held identifier repeats the held token.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Retry {
        /// Every field equals the held row's.
        Same,

        /// Some field differs.
        Changed,
    }

    use Digest::InUse;
    use Expiry::Behind;
    use Pin::Outstanding;
    use Retry::Same;

    /// What a token event did; the refusals are `StoreError` variants.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
    pub(in super::super) enum Reason {
        /// `Ok(token_id)`, a new row.
        #[reason(message = "site token minted")]
        Minted,

        /// `Ok(token_id)`, the held row unchanged.
        #[reason(message = "site token mint repeated")]
        Retried,

        /// `Ok((enrollment_id, issued))`.
        #[reason(message = "site token redeemed")]
        Redeemed,

        /// `Ok(())`, the row removed.
        #[reason(message = "site token revoked")]
        Revoked,

        /// No call: the clock passed `expires_at`.
        #[reason(message = "site token expired")]
        Lapsed,

        /// `StoreError::NameTaken`.
        #[reason(message = "site name is already taken")]
        NameTaken,

        /// `StoreError::NameDeleted`.
        #[reason(message = "site name was deleted")]
        NameDeleted,

        /// `StoreError::TokenOutstanding`.
        #[reason(message = "a live site token already pins this site name")]
        TokenOutstanding,

        /// `StoreError::Backend`.
        #[reason(message = "site token digest is already in use")]
        DigestInUse,

        /// `StoreError::Backend`.
        #[reason(message = "site token id is already in use")]
        IdInUse,

        /// `StoreError::TokenInvalid`.
        #[reason(message = "site token is not valid")]
        TokenInvalid,

        /// `StoreError::KeyReused`.
        #[reason(message = "key was enrolled before")]
        KeyReused,

        /// Whatever `sign` returned: `KeyMismatch` or `Backend`.
        #[reason(message = "signing failed")]
        SignFailed,

        /// `StoreError::NotFound`.
        #[reason(message = "no such site token")]
        NotFound,
    }

    /// The state `event` moves `token` to, given `facts`; `None` when `token` does not take `event`.
    #[step]
    pub(in super::super) fn step(token: &Token, event: Event, facts: Facts) -> Option<Transition<Token, Reason>> {
        match token {
            Absent => match (event, facts) {
                (Mint, Facts { name: Held | Frozen, .. }) => to(Absent, Reason::NameTaken),
                (
                    Mint,
                    Facts {
                        name: Deleted,
                        opt_in: Refuses,
                        ..
                    },
                ) => to(Absent, Reason::NameDeleted),
                (Mint, Facts { pin: Outstanding, .. }) => to(Absent, Reason::TokenOutstanding),
                (Mint, Facts { digest: InUse, .. }) => to(Absent, Reason::DigestInUse),
                (Mint, Facts { expiry: Behind, .. }) => to(Expired, Reason::Minted),
                (Mint, _) => to(Live, Reason::Minted),
                (Redeem, _) => to(Absent, Reason::TokenInvalid),
                (Revoke, _) => to(Absent, Reason::NotFound),
                (Expire, _) => reject(),
            },

            Live => match (event, facts) {
                (Mint, Facts { retry: Same, .. }) => to(Live, Reason::Retried),
                (Mint, _) => to(Live, Reason::IdInUse),
                (Redeem, Facts { name: Held | Frozen, .. }) => to(Live, Reason::NameTaken),
                // A token that lost its name is removed, not kept for a retry.
                (
                    Redeem,
                    Facts {
                        name: Deleted,
                        opt_in: Refuses,
                        ..
                    },
                ) => to(Absent, Reason::NameDeleted),
                (Redeem, Facts { sign: Failed, .. }) => to(Live, Reason::SignFailed),
                (Redeem, Facts { key: Enrolled, .. }) => to(Live, Reason::KeyReused),
                (Redeem, _) => to(Spent, Reason::Redeemed),
                (Revoke, _) => to(Absent, Reason::Revoked),
                (Expire, _) => to(Expired, Reason::Lapsed),
            },

            Expired => match (event, facts) {
                (Mint, Facts { retry: Same, .. }) => to(Expired, Reason::Retried),
                (Mint, _) => to(Expired, Reason::IdInUse),
                (Redeem, _) => to(Expired, Reason::TokenInvalid),
                (Revoke, _) => to(Absent, Reason::Revoked),
                (Expire, _) => reject(),
            },

            Spent => match (event, facts) {
                (Mint, Facts { retry: Same, .. }) => to(Spent, Reason::Retried),
                (Mint, _) => to(Spent, Reason::IdInUse),
                (Redeem, _) => to(Spent, Reason::TokenInvalid),
                // The row stays as issuance provenance.
                (Revoke, _) => to(Spent, Reason::NotFound),
                (Expire, _) => reject(),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Name
// ---------------------------------------------------------------------------

/// One site name.
pub(super) mod name {
    use machine::{Reason, step};

    use super::{
        Key::{self, Enrolled},
        OptIn::{self, Refuses},
        Sign::{self, Failed},
        token::Token::{self, Absent, Expired, Spent},
    };

    /// Where a name is.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Name {
        /// No record, never deleted.
        Free,

        /// No record, deleted before.
        Deleted,

        /// A record that admits renewals.
        Held,

        /// A record frozen by a fork.
        Frozen,
    }

    use Name::{Deleted, Free, Frozen, Held};

    /// What happens to a name.
    #[derive(Clone, Copy, Debug)]
    pub(in super::super) enum Event {
        /// `redeem_and_issue` with a token that pins this name.
        Redeem,

        /// `seed_reserved` for this name.
        Seed,

        /// `renew_and_issue` for this name.
        Renew,

        /// `delete_enrollment`.
        Delete,
    }

    use Event::{Delete, Redeem, Renew, Seed};

    /// What the rules read besides the name.
    #[derive(Clone, Copy, Debug)]
    pub(in super::super) struct Facts {
        /// Redeem: the state of the presented token.
        pub(in super::super) token: Token,

        /// Redeem: whether the token may enroll a deleted name.
        pub(in super::super) opt_in: OptIn,

        /// Redeem, renew: what `sign` returned.
        pub(in super::super) sign: Sign,

        /// Redeem, renew: whether the requested key was enrolled before.
        pub(in super::super) key: Key,

        /// Seed: who created the record.
        pub(in super::super) origin: Origin,

        /// Seed: the seed's generation against the record's.
        pub(in super::super) generation: Generation,

        /// Seed: whether the record holds the seed's key.
        pub(in super::super) seeded: Seeded,

        /// Renew: which of the record's keys the presented leaf certifies.
        pub(in super::super) presented: Presented,

        /// Renew: which key the request asks for.
        pub(in super::super) requested: Requested,

        /// Renew: the presented leaf's `notBefore` against the record's times.
        pub(in super::super) leaf: Leaf,
    }

    /// Who created the record; fixed for the record's life.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Origin {
        /// A redeemed token.
        Token,

        /// A bootstrap seed: the name is reserved.
        Bootstrap,
    }

    /// The seed's generation against the one the record applied.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Generation {
        /// Lower: a rollback or a replay.
        Older,

        /// Equal.
        Same,

        /// Higher, or the record applied none.
        Newer,
    }

    /// Whether the record holds the seed's key.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Seeded {
        /// As its current or its previous key.
        Known,

        /// As neither.
        Unknown,
    }

    /// Which of the record's keys the presented leaf certifies.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Presented {
        /// The current key.
        Current,

        /// The key the current one replaced.
        Previous,

        /// Neither.
        Stray,
    }

    /// Which key the request asks for; the first that applies.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Requested {
        /// The presented key.
        Presented,

        /// The record's current key.
        Current,

        /// The record's previous key.
        Previous,

        /// Any other.
        Other,
    }

    /// The presented leaf's `notBefore` against the record, with `RECORD_SKEW` of slack.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in super::super) enum Leaf {
        /// Before `epoch_at`: from an enrollment a recovery replaced.
        BeforeEpoch,

        /// Between `epoch_at` and `recorded_at`.
        Within,

        /// After `recorded_at`: the database was restored.
        AfterRecord,
    }

    use Generation::{Older, Same};
    use Leaf::{AfterRecord, BeforeEpoch};
    use Origin::Token as ByToken;
    use Seeded::Known;

    /// What a name event did; the refusals are `StoreError`, `Refusal` and `Seeded` variants.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
    pub(in super::super) enum Reason {
        /// `Ok((enrollment_id, issued))`, a new record.
        #[reason(message = "site enrolled")]
        Redeemed,

        /// `Seeded::Registered`, a new reserved record.
        #[reason(message = "reserved name registered")]
        Registered,

        /// `Seeded::Reset`: new key, new epoch, freeze cleared.
        #[reason(message = "a newer seed replaced the record's key")]
        Reset,

        /// `Seeded::Acknowledged`: only the generation is recorded.
        #[reason(message = "a newer seed for a held key")]
        Acknowledged,

        /// `Seeded::Unchanged`.
        #[reason(message = "the record already reflects this seed")]
        SeedUnchanged,

        /// `Seeded::Older`.
        #[reason(message = "the seed is older than the one applied")]
        SeedOlder,

        /// `Seeded::NotReserved`.
        #[reason(message = "a record that is not reserved holds the name")]
        NotReserved,

        /// `RenewAction::Rotate`: the requested key becomes current.
        #[reason(message = "renewed with a new key")]
        Rotated,

        /// `RenewAction::Resign`: record unchanged.
        #[reason(message = "current key signed again")]
        Resigned,

        /// `Ok(())`, the record removed, the name recorded as deleted.
        #[reason(message = "enrollment deleted")]
        Removed,

        /// `StoreError::TokenInvalid`.
        #[reason(message = "site token is not valid")]
        TokenInvalid,

        /// `StoreError::NameTaken`.
        #[reason(message = "site name is already taken")]
        NameTaken,

        /// `StoreError::NameDeleted`.
        #[reason(message = "site name was deleted")]
        NameDeleted,

        /// `StoreError::KeyReused` on redeem, `Refusal::KeyReused` on renew.
        #[reason(message = "key was enrolled before")]
        KeyReused,

        /// Whatever `sign` returned.
        #[reason(message = "signing failed")]
        SignFailed,

        /// `Refusal::UnknownSite`.
        #[reason(message = "no enrollment holds this site name")]
        UnknownSite,

        /// `Refusal::Forked`.
        #[reason(message = "a replaced key asked for a new key; the record is now frozen")]
        Forked,

        /// `Refusal::Frozen`.
        #[reason(message = "the record is frozen until a grid-admin deletes it")]
        Frozen,

        /// `Refusal::Superseded`.
        #[reason(message = "the presented certificate predates the site's current enrollment")]
        Superseded,

        /// `Refusal::RecordBehind`.
        #[reason(message = "the presented certificate is newer than the site's record")]
        RecordBehind,

        /// `StoreError::NotFound`.
        #[reason(message = "no enrollment holds this site name")]
        NotFound,
    }

    /// The state `event` moves `name` to, given `facts`; `None` when `name` does not take `event`.
    #[step]
    pub(in super::super) fn step(name: &Name, event: Event, facts: Facts) -> Option<Transition<Name, Reason>> {
        match name {
            Free => match (event, facts) {
                (
                    Redeem,
                    Facts {
                        token: Absent | Expired | Spent,
                        ..
                    },
                ) => to(Free, Reason::TokenInvalid),
                (Redeem, Facts { sign: Failed, .. }) => to(Free, Reason::SignFailed),
                (Redeem, Facts { key: Enrolled, .. }) => to(Free, Reason::KeyReused),
                (Redeem, _) => to(Held, Reason::Redeemed),
                (Seed, _) => to(Held, Reason::Registered),
                (Renew, _) => to(Free, Reason::UnknownSite),
                (Delete, _) => to(Free, Reason::NotFound),
            },

            Deleted => match (event, facts) {
                (
                    Redeem,
                    Facts {
                        token: Absent | Expired | Spent,
                        ..
                    },
                ) => to(Deleted, Reason::TokenInvalid),
                (Redeem, Facts { opt_in: Refuses, .. }) => to(Deleted, Reason::NameDeleted),
                (Redeem, Facts { sign: Failed, .. }) => to(Deleted, Reason::SignFailed),
                (Redeem, Facts { key: Enrolled, .. }) => to(Deleted, Reason::KeyReused),
                (Redeem, _) => to(Held, Reason::Redeemed),
                // A seed does not read the deleted names.
                (Seed, _) => to(Held, Reason::Registered),
                (Renew, _) => to(Deleted, Reason::UnknownSite),
                (Delete, _) => to(Deleted, Reason::NotFound),
            },

            Held => match (event, facts) {
                (
                    Redeem,
                    Facts {
                        token: Absent | Expired | Spent,
                        ..
                    },
                ) => to(Held, Reason::TokenInvalid),
                (Redeem, _) => to(Held, Reason::NameTaken),

                (Seed, Facts { origin: ByToken, .. }) => to(Held, Reason::NotReserved),
                (Seed, Facts { generation: Older, .. }) => to(Held, Reason::SeedOlder),
                (Seed, Facts { generation: Same, .. }) => to(Held, Reason::SeedUnchanged),
                (Seed, Facts { seeded: Known, .. }) => to(Held, Reason::Acknowledged),
                (Seed, _) => to(Held, Reason::Reset),

                // The request names a key the record already holds.
                (
                    Renew,
                    Facts {
                        requested: Requested::Presented,
                        ..
                    },
                ) => to(Held, Reason::KeyReused),
                (
                    Renew,
                    Facts {
                        presented: Presented::Current,
                        requested: Requested::Previous,
                        ..
                    },
                ) => to(Held, Reason::KeyReused),

                // The current key rotates to a key never enrolled.
                (
                    Renew,
                    Facts {
                        presented: Presented::Current,
                        key: Enrolled,
                        ..
                    },
                ) => to(Held, Reason::KeyReused),
                (
                    Renew,
                    Facts {
                        presented: Presented::Current,
                        sign: Failed,
                        ..
                    },
                ) => to(Held, Reason::SignFailed),
                (
                    Renew,
                    Facts {
                        presented: Presented::Current,
                        ..
                    },
                ) => to(Held, Reason::Rotated),

                // The replaced key retries a renewal whose response was lost.
                (
                    Renew,
                    Facts {
                        presented: Presented::Previous,
                        requested: Requested::Current,
                        sign: Failed,
                        ..
                    },
                ) => to(Held, Reason::SignFailed),
                (
                    Renew,
                    Facts {
                        presented: Presented::Previous,
                        requested: Requested::Current,
                        ..
                    },
                ) => to(Held, Reason::Resigned),

                // Any other leaf: from another incarnation, or a second holder.
                (Renew, Facts { leaf: BeforeEpoch, .. }) => to(Held, Reason::Superseded),
                (Renew, Facts { leaf: AfterRecord, .. }) => to(Held, Reason::RecordBehind),
                (Renew, _) => to(Frozen, Reason::Forked),

                (Delete, _) => to(Deleted, Reason::Removed),
            },

            Frozen => match (event, facts) {
                (
                    Redeem,
                    Facts {
                        token: Absent | Expired | Spent,
                        ..
                    },
                ) => to(Frozen, Reason::TokenInvalid),
                (Redeem, _) => to(Frozen, Reason::NameTaken),

                (Seed, Facts { origin: ByToken, .. }) => to(Frozen, Reason::NotReserved),
                (Seed, Facts { generation: Older, .. }) => to(Frozen, Reason::SeedOlder),
                (Seed, Facts { generation: Same, .. }) => to(Frozen, Reason::SeedUnchanged),
                (Seed, Facts { seeded: Known, .. }) => to(Frozen, Reason::Acknowledged),
                // Only a seed for a key the record never held clears a freeze.
                (Seed, _) => to(Held, Reason::Reset),

                (Renew, _) => to(Frozen, Reason::Frozen),
                (Delete, _) => to(Deleted, Reason::Removed),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::{Key, OptIn, Sign, name, token};
    use crate::store::renewal::{self, Held, RECORD_SKEW, Refusal, RenewAction, Renewal, SeedRecord, Seeded};

    #[test]
    fn the_renew_rules_agree_with_decide() {
        let epoch = OffsetDateTime::UNIX_EPOCH.saturating_add(Duration::days(100));
        let recorded = epoch.saturating_add(Duration::days(1));
        let second = Duration::seconds(1);
        let floor = epoch.saturating_sub(RECORD_SKEW);
        let ceiling = recorded.saturating_add(RECORD_SKEW);
        let times = [
            floor.saturating_sub(second),
            floor,
            epoch,
            ceiling,
            ceiling.saturating_add(second),
        ];
        let mut cases = 0_u32;
        for presented in KEYS {
            for requested in KEYS {
                for previous in [Some(PREVIOUS), None] {
                    for frozen in [false, true] {
                        for not_before in times {
                            let held = Held {
                                frozen,
                                recorded_at: recorded,
                                ..Held::new(Uuid::nil(), CURRENT.to_owned(), previous.map(str::to_owned), epoch)
                            };
                            let renewal = Renewal {
                                site_name: "site".to_owned(),
                                presented_key: presented.to_owned(),
                                requested_key: requested.to_owned(),
                                presented_not_before: not_before,
                            };
                            let state = if frozen { name::Name::Frozen } else { name::Name::Held };
                            let decided = renewal::decide(Some(&held), &renewal);
                            let wanted_state = if decided == Err(Refusal::Forked) {
                                name::Name::Frozen
                            } else {
                                state
                            };
                            let wanted = match decided {
                                Ok(RenewAction::Rotate) => name::Reason::Rotated,
                                Ok(RenewAction::Resign) => name::Reason::Resigned,
                                Err(Refusal::UnknownSite) => name::Reason::UnknownSite,
                                Err(Refusal::KeyReused) => name::Reason::KeyReused,
                                Err(Refusal::Forked) => name::Reason::Forked,
                                Err(Refusal::Frozen) => name::Reason::Frozen,
                                Err(Refusal::Superseded) => name::Reason::Superseded,
                                Err(Refusal::RecordBehind) => name::Reason::RecordBehind,
                            };
                            let stepped = name::step(&state, name::Event::Renew, renew_facts(&held, &renewal));
                            assert_eq!(
                                stepped.map(|next| (next.state, next.reason)),
                                Some((wanted_state, wanted)),
                                "presented {presented}, requested {requested}, previous {previous:?}, frozen {frozen}, \
                                 notBefore {not_before}"
                            );
                            cases = cases.saturating_add(1);
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 320, "every combination ran");
    }

    #[test]
    fn the_seed_rules_agree_with_seed_decision() {
        let epoch = OffsetDateTime::UNIX_EPOCH;
        let mut cases = 0_u32;
        for reserved in [false, true] {
            for applied in [None, Some(5)] {
                for generation in [4, 5, 6] {
                    for key in [CURRENT, PREVIOUS, OTHER] {
                        for previous in [Some(PREVIOUS), None] {
                            for frozen in [false, true] {
                                let held = Held {
                                    frozen,
                                    seed_generation: applied,
                                    ..Held::new(Uuid::nil(), CURRENT.to_owned(), previous.map(str::to_owned), epoch)
                                };
                                let seed = SeedRecord {
                                    site_name: "site".to_owned(),
                                    key_sha256: key.to_owned(),
                                    generation,
                                    issued_at: epoch,
                                };
                                let state = if frozen { name::Name::Frozen } else { name::Name::Held };
                                let decided = renewal::seed_decision(Some((&held, reserved)), &seed);
                                let wanted_state = if matches!(decided, Seeded::Reset { .. }) {
                                    name::Name::Held
                                } else {
                                    state
                                };
                                let wanted = match decided {
                                    Seeded::Registered => name::Reason::Registered,
                                    Seeded::Reset { .. } => name::Reason::Reset,
                                    Seeded::Acknowledged => name::Reason::Acknowledged,
                                    Seeded::Unchanged => name::Reason::SeedUnchanged,
                                    Seeded::Older => name::Reason::SeedOlder,
                                    Seeded::NotReserved => name::Reason::NotReserved,
                                };
                                let stepped = name::step(&state, name::Event::Seed, seed_facts(&held, reserved, &seed));
                                assert_eq!(
                                    stepped.map(|next| (next.state, next.reason)),
                                    Some((wanted_state, wanted)),
                                    "reserved {reserved}, applied {applied:?}, seed {generation}, key {key}, \
                                     previous {previous:?}, frozen {frozen}"
                                );
                                cases = cases.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 144, "every combination ran");
    }

    #[test]
    fn the_token_rules_print() {
        let mut text = String::from(HEADER);
        for row in token::table() {
            line(&mut text, row.from, row.on, row.when, row.to, row.reason.code());
        }

        println!("{text}\n{}", token::MERMAID);
        assert!(text.lines().count() > HEADER.lines().count(), "the token step has rules");
    }

    #[test]
    fn the_name_rules_print() {
        let mut text = String::from(HEADER);
        for row in name::table() {
            line(&mut text, row.from, row.on, row.when, row.to, row.reason.code());
        }

        println!("{text}\n{}", name::MERMAID);
        assert!(text.lines().count() > HEADER.lines().count(), "the name step has rules");
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// The record's current key.
    const CURRENT: &str = "current";

    /// The key the current one replaced.
    const PREVIOUS: &str = "previous";

    /// A key the record never held.
    const OTHER: &str = "other";

    /// Every key a request can present or ask for.
    const KEYS: [&str; 4] = [CURRENT, PREVIOUS, OTHER, "another"];

    /// Facts no renew or seed rule reads.
    fn base() -> name::Facts {
        name::Facts {
            token: token::Token::Absent,
            opt_in: OptIn::Refuses,
            sign: Sign::Signed,
            key: Key::New,
            origin: name::Origin::Token,
            generation: name::Generation::Newer,
            seeded: name::Seeded::Unknown,
            presented: name::Presented::Stray,
            requested: name::Requested::Other,
            leaf: name::Leaf::Within,
        }
    }

    /// What the renew rules read from a record and a request.
    fn renew_facts(held: &Held, renewal: &Renewal) -> name::Facts {
        let previous = held.previous_key.as_ref();
        let presented = if renewal.presented_key == held.current_key {
            name::Presented::Current
        } else if previous == Some(&renewal.presented_key) {
            name::Presented::Previous
        } else {
            name::Presented::Stray
        };
        let requested = if renewal.requested_key == renewal.presented_key {
            name::Requested::Presented
        } else if renewal.requested_key == held.current_key {
            name::Requested::Current
        } else if previous == Some(&renewal.requested_key) {
            name::Requested::Previous
        } else {
            name::Requested::Other
        };
        let leaf = if renewal.presented_not_before.saturating_add(RECORD_SKEW) < held.epoch_at {
            name::Leaf::BeforeEpoch
        } else if renewal.presented_not_before > held.recorded_at.saturating_add(RECORD_SKEW) {
            name::Leaf::AfterRecord
        } else {
            name::Leaf::Within
        };

        name::Facts {
            presented,
            requested,
            leaf,
            ..base()
        }
    }

    /// What the seed rules read from a record and a seed.
    fn seed_facts(held: &Held, reserved: bool, seed: &SeedRecord) -> name::Facts {
        let generation = match held.seed_generation {
            Some(applied) if applied > seed.generation => name::Generation::Older,
            Some(applied) if applied == seed.generation => name::Generation::Same,
            _ => name::Generation::Newer,
        };
        let known = held.current_key == seed.key_sha256 || held.previous_key.as_ref() == Some(&seed.key_sha256);

        name::Facts {
            origin: if reserved { name::Origin::Bootstrap } else { name::Origin::Token },
            generation,
            seeded: if known { name::Seeded::Known } else { name::Seeded::Unknown },
            ..base()
        }
    }

    /// The Markdown table header.
    const HEADER: &str = "| From | On | When | To | Result |\n|---|---|---|---|---|\n";

    /// Append one rule as a Markdown row.
    fn line(text: &mut String, from: &[&str], on: &str, when: &str, to: &str, code: &str) {
        writeln!(text, "| {} | {on} | {when} | {to} | {code} |", from.join(", "))
            .unwrap_or_else(|_| std::process::abort());
    }
}
