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
//!
//! A state carries the data it holds, and a rule builds the next state's data,
//! so the spec says what every event writes.

use time::OffsetDateTime;

mod memory;
pub(super) mod run;
#[cfg(test)]
mod tests;

/// A public key, as its SHA-256.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Key([u8; 32]);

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
pub(super) enum History {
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
    use machine::{Facts, Reason, step};
    use uuid::Uuid;

    use super::{
        History::{self, Enrolled},
        OptIn::{self, Refuses},
        Sign::{self, Failed},
        name::Name::{self, Deleted, Frozen, Held},
    };

    /// Where a token is. Its row is fixed at mint; only the spender is written later.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Token {
        /// No row: never minted, revoked, or forfeited.
        Absent,

        /// A row, not redeemed, `expires_at` ahead of the clock.
        Live,

        /// A row, not redeemed, `expires_at` behind the clock.
        Expired,

        /// A row redeemed by this enrollment.
        Spent(Uuid),
    }

    use Token::{Absent, Expired, Live, Spent};

    /// What happens to a token.
    #[derive(Clone, Copy, Debug)]
    pub(super) enum Event {
        /// `mint_site_token` with this identifier.
        Mint,

        /// `redeem_and_issue` with this token's digest, for a new enrollment with this identifier.
        Redeem(Uuid),

        /// `revoke_site_token`.
        Revoke,

        /// The clock passes `expires_at`.
        #[cfg_attr(not(test), expect(dead_code, reason = "no call: a store reads the clock"))]
        Expire,
    }

    use Event::{Expire, Mint, Redeem, Revoke};

    /// What the rules read besides the token.
    #[derive(Clone, Copy, Debug, Facts)]
    pub(super) struct Facts {
        /// The state of the name the token pins.
        pub(super) name: Name,

        /// Whether the token may enroll a deleted name.
        pub(super) opt_in: OptIn,

        /// Whether another token pins the same name.
        pub(super) pin: Pin,

        /// Whether another token has the same digest.
        pub(super) digest: Digest,

        /// Whether the minted `expires_at` is ahead of the clock.
        pub(super) expiry: Expiry,

        /// Whether a mint of a held identifier repeats the held token.
        pub(super) retry: Retry,

        /// What `sign` returned.
        pub(super) sign: Sign,

        /// Whether the signed key was enrolled before.
        pub(super) history: History,
    }

    /// Whether another token pins the same name.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Pin {
        /// Another `Live` token pins it.
        Outstanding,

        /// None does.
        Clear,
    }

    /// Whether another token has the same digest.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Digest {
        /// Some token row holds it.
        InUse,

        /// None does.
        Unused,
    }

    /// Whether the minted `expires_at` is ahead of the clock.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Expiry {
        /// Ahead.
        Ahead,

        /// Behind: mint does not refuse it.
        Behind,
    }

    /// Whether a mint of a held identifier repeats the held token.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Retry {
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
    pub(super) enum Reason {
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
    pub(super) fn step(token: &Token, event: Event, facts: Facts) -> Option<Transition<Token, Reason>> {
        match token {
            Absent => match (event, facts) {
                (
                    Mint,
                    Facts {
                        name: Held(_) | Frozen(_),
                        ..
                    },
                ) => to(Absent, Reason::NameTaken),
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
                (Redeem(_), _) => to(Absent, Reason::TokenInvalid),
                (Revoke, _) => to(Absent, Reason::NotFound),
                (Expire, _) => reject(),
            },

            Live => match (event, facts) {
                (Mint, Facts { retry: Same, .. }) => to(Live, Reason::Retried),
                (Mint, _) => to(Live, Reason::IdInUse),
                // Signing comes first, so its failure never costs the site its token.
                (Redeem(_), Facts { sign: Failed, .. }) => to(Live, Reason::SignFailed),
                (
                    Redeem(_),
                    Facts {
                        name: Held(_) | Frozen(_),
                        ..
                    },
                ) => to(Live, Reason::NameTaken),
                // A token that lost its name is removed, not kept for a retry.
                (
                    Redeem(_),
                    Facts {
                        name: Deleted,
                        opt_in: Refuses,
                        ..
                    },
                ) => to(Absent, Reason::NameDeleted),
                (Redeem(_), Facts { history: Enrolled, .. }) => to(Live, Reason::KeyReused),
                (Redeem(enrollment), _) => to(Spent(enrollment), Reason::Redeemed),
                (Revoke, _) => to(Absent, Reason::Revoked),
                (Expire, _) => to(Expired, Reason::Lapsed),
            },

            Expired => match (event, facts) {
                (Mint, Facts { retry: Same, .. }) => to(Expired, Reason::Retried),
                (Mint, _) => to(Expired, Reason::IdInUse),
                (Redeem(_), _) => to(Expired, Reason::TokenInvalid),
                (Revoke, _) => to(Absent, Reason::Revoked),
                (Expire, _) => reject(),
            },

            Spent(enrollment) => match (event, facts) {
                (Mint, Facts { retry: Same, .. }) => to(Spent(*enrollment), Reason::Retried),
                (Mint, _) => to(Spent(*enrollment), Reason::IdInUse),
                (Redeem(_), _) => to(Spent(*enrollment), Reason::TokenInvalid),
                // The row stays as issuance provenance.
                (Revoke, _) => to(Spent(*enrollment), Reason::NotFound),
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
    use machine::{Facts, Reason, step};
    use uuid::Uuid;

    use super::{
        History::{self, Enrolled},
        Key, OffsetDateTime,
        OptIn::{self, Refuses},
        Sign::{self, Failed},
        token::Token::{self, Absent, Expired, Spent},
    };

    /// Where a name is.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in crate::store) enum Name {
        /// No record, never deleted.
        Free,

        /// No record, deleted before.
        Deleted,

        /// A record that admits renewals.
        Held(Record),

        /// A record frozen by a fork.
        Frozen(Record),
    }

    use Name::{Deleted, Free, Frozen, Held};

    /// A name's enrollment record.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in crate::store) struct Record {
        /// The record's identifier, kept across renewals and seed resets.
        pub(in crate::store) id: Uuid,

        /// Who created the record.
        pub(in crate::store) origin: Origin,

        /// The key the latest issued leaf certifies.
        pub(in crate::store) current: Key,

        /// The key it replaced, kept so a renewal whose response was lost can retry.
        pub(in crate::store) previous: Option<Key>,

        /// When the record last took a new key.
        pub(in crate::store) recorded_at: OffsetDateTime,

        /// When this incarnation of the record began: its insert, or a seed reset.
        pub(in crate::store) epoch_at: OffsetDateTime,

        /// When the latest certificate issued for the name expires.
        pub(in crate::store) not_after: Option<OffsetDateTime>,

        /// The last bootstrap seed applied.
        pub(in crate::store) generation: Option<u64>,
    }

    /// Who created a record; fixed for the record's life.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(in crate::store) enum Origin {
        /// A redeemed token.
        Invite,

        /// A bootstrap seed: the name is reserved.
        Bootstrap,
    }

    /// What happens to a name.
    #[derive(Clone, Copy, Debug)]
    pub(super) enum Event {
        /// `redeem_and_issue` with a token that pins this name.
        Redeem(Enrollment),

        /// `renew_and_issue` for this name.
        Renew(Request),

        /// `seed_reserved` for this name.
        Seed(Seeding),

        /// `delete_enrollment`.
        Delete,
    }

    use Event::{Delete, Redeem, Renew, Seed};

    /// A redeem: what the caller brings when the token is live and signing succeeds.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Enrollment {
        /// The identifier of the record to create.
        pub(super) id: Uuid,

        /// The key the signed certificate certifies.
        pub(super) key: Key,

        /// When the signed certificate expires.
        pub(super) not_after: Option<OffsetDateTime>,

        /// The store's clock.
        pub(super) at: OffsetDateTime,
    }

    /// A renewal.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Request {
        /// The key the site asks to have certified next.
        pub(super) key: Key,

        /// When the newly signed certificate expires.
        pub(super) not_after: Option<OffsetDateTime>,

        /// The store's clock.
        pub(super) at: OffsetDateTime,
    }

    /// A verified bootstrap seed.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Seeding {
        /// The identifier of the record to create, if the name has none.
        pub(super) id: Uuid,

        /// The key bootstrap issued.
        pub(super) key: Key,

        /// Increases with every identity bootstrap issues.
        pub(super) generation: u64,

        /// The seeded leaf's `notBefore`.
        pub(super) issued_at: OffsetDateTime,

        /// The store's clock.
        pub(super) at: OffsetDateTime,
    }

    /// What the rules read besides the name and the event.
    #[derive(Clone, Copy, Debug, Facts)]
    pub(super) struct Facts {
        /// Redeem: the state of the presented token.
        pub(super) token: Token,

        /// Redeem: whether the token may enroll a deleted name.
        pub(super) opt_in: OptIn,

        /// Redeem, renew: what `sign` returned.
        pub(super) sign: Sign,

        /// Redeem, renew: whether the key to certify was enrolled before.
        pub(super) history: History,

        /// Renew: which of the record's keys the site connected with.
        pub(super) connects_with: ConnectsWith,

        /// Renew: which key the site asks for.
        pub(super) asks_for: AsksFor,

        /// Renew: the presented leaf's `notBefore` against the record's times.
        pub(super) leaf: Leaf,

        /// Seed: the seed's generation against the record's.
        pub(super) seed_age: SeedAge,

        /// Seed: whether the record holds the seed's key.
        pub(super) seed_key: SeedKey,
    }

    /// Which of the record's keys the presented leaf certifies; the first that applies.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum ConnectsWith {
        /// The current key.
        Current,

        /// The key the current one replaced.
        Previous,

        /// Neither.
        Stray,
    }

    /// Which key the request asks for; the first that applies.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum AsksFor {
        /// The key it connected with.
        SameKey,

        /// The record's current key.
        Current,

        /// The record's previous key.
        Previous,

        /// Any other.
        Other,
    }

    /// The presented leaf's `notBefore` against the record, with `RECORD_SKEW` of slack.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Leaf {
        /// Before `epoch_at`: from an enrollment a recovery replaced.
        BeforeEpoch,

        /// Between `epoch_at` and `recorded_at`.
        Within,

        /// After `recorded_at`: the database was restored.
        AfterRecord,
    }

    /// The seed's generation against the one the record applied.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum SeedAge {
        /// Lower: a rollback or a replay.
        Older,

        /// Equal.
        Same,

        /// Higher, or the record applied none.
        Newer,
    }

    /// Whether the record holds the seed's key.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum SeedKey {
        /// As its current or its previous key.
        Known,

        /// As neither.
        Unknown,
    }

    use Leaf::{AfterRecord, BeforeEpoch};
    use Origin::{Bootstrap, Invite};
    use SeedAge::{Older, Same};
    use SeedKey::Known;

    /// What a name event did; the refusals are `StoreError`, `Refusal` and `Seeded` variants.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
    pub(super) enum Reason {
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

        /// `RenewAction::Resign`: only the expiry moves.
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
    #[expect(clippy::too_many_lines, reason = "one match is the whole spec")]
    #[step]
    pub(super) fn step(name: &Name, event: Event, facts: Facts) -> Option<Transition<Name, Reason>> {
        match name {
            Free => match (event, facts) {
                (
                    Redeem(_),
                    Facts {
                        token: Absent | Expired | Spent(_),
                        ..
                    },
                ) => to(Free, Reason::TokenInvalid),
                (Redeem(_), Facts { sign: Failed, .. }) => to(Free, Reason::SignFailed),
                (Redeem(_), Facts { history: Enrolled, .. }) => to(Free, Reason::KeyReused),
                (Redeem(new), _) => to(
                    Held(Record {
                        id: new.id,
                        origin: Invite,
                        current: new.key,
                        previous: None,
                        recorded_at: new.at,
                        epoch_at: new.at,
                        not_after: new.not_after,
                        generation: None,
                    }),
                    Reason::Redeemed,
                ),
                (Seed(seed), _) => to(
                    Held(Record {
                        id: seed.id,
                        origin: Bootstrap,
                        current: seed.key,
                        previous: None,
                        recorded_at: seed.at,
                        epoch_at: seed.issued_at,
                        not_after: None,
                        generation: Some(seed.generation),
                    }),
                    Reason::Registered,
                ),
                (Renew(_), _) => to(Free, Reason::UnknownSite),
                (Delete, _) => to(Free, Reason::NotFound),
            },

            Deleted => match (event, facts) {
                (
                    Redeem(_),
                    Facts {
                        token: Absent | Expired | Spent(_),
                        ..
                    },
                ) => to(Deleted, Reason::TokenInvalid),
                (Redeem(_), Facts { sign: Failed, .. }) => to(Deleted, Reason::SignFailed),
                (Redeem(_), Facts { opt_in: Refuses, .. }) => to(Deleted, Reason::NameDeleted),
                (Redeem(_), Facts { history: Enrolled, .. }) => to(Deleted, Reason::KeyReused),
                (Redeem(new), _) => to(
                    Held(Record {
                        id: new.id,
                        origin: Invite,
                        current: new.key,
                        previous: None,
                        recorded_at: new.at,
                        epoch_at: new.at,
                        not_after: new.not_after,
                        generation: None,
                    }),
                    Reason::Redeemed,
                ),
                // A seed does not read the deleted names.
                (Seed(seed), _) => to(
                    Held(Record {
                        id: seed.id,
                        origin: Bootstrap,
                        current: seed.key,
                        previous: None,
                        recorded_at: seed.at,
                        epoch_at: seed.issued_at,
                        not_after: None,
                        generation: Some(seed.generation),
                    }),
                    Reason::Registered,
                ),
                (Renew(_), _) => to(Deleted, Reason::UnknownSite),
                (Delete, _) => to(Deleted, Reason::NotFound),
            },

            Held(record) => match (event, facts) {
                (
                    Redeem(_),
                    Facts {
                        token: Absent | Expired | Spent(_),
                        ..
                    },
                ) => to(Held(*record), Reason::TokenInvalid),
                (Redeem(_), Facts { sign: Failed, .. }) => to(Held(*record), Reason::SignFailed),
                (Redeem(_), _) => to(Held(*record), Reason::NameTaken),

                // The request names a key the record already holds, or one enrolled before.
                (
                    Renew(_),
                    Facts {
                        asks_for: AsksFor::SameKey,
                        ..
                    }
                    | Facts {
                        connects_with: ConnectsWith::Current,
                        asks_for: AsksFor::Previous,
                        ..
                    }
                    | Facts {
                        connects_with: ConnectsWith::Current,
                        history: Enrolled,
                        ..
                    },
                ) => to(Held(*record), Reason::KeyReused),

                // Both renewals below sign a certificate first.
                (
                    Renew(_),
                    Facts {
                        connects_with: ConnectsWith::Current,
                        sign: Failed,
                        ..
                    }
                    | Facts {
                        connects_with: ConnectsWith::Previous,
                        asks_for: AsksFor::Current,
                        sign: Failed,
                        ..
                    },
                ) => to(Held(*record), Reason::SignFailed),

                // The current key rotates.
                (
                    Renew(request),
                    Facts {
                        connects_with: ConnectsWith::Current,
                        ..
                    },
                ) => to(
                    Held(Record {
                        current: request.key,
                        previous: Some(record.current),
                        recorded_at: request.at,
                        not_after: request.not_after,
                        ..*record
                    }),
                    Reason::Rotated,
                ),

                // The replaced key retries a renewal whose response was lost.
                (
                    Renew(request),
                    Facts {
                        connects_with: ConnectsWith::Previous,
                        asks_for: AsksFor::Current,
                        ..
                    },
                ) => to(
                    Held(Record {
                        not_after: request.not_after,
                        ..*record
                    }),
                    Reason::Resigned,
                ),

                // Any other leaf: from another incarnation, or a second holder.
                (Renew(_), Facts { leaf: BeforeEpoch, .. }) => to(Held(*record), Reason::Superseded),
                (Renew(_), Facts { leaf: AfterRecord, .. }) => to(Held(*record), Reason::RecordBehind),
                (Renew(_), _) => to(Frozen(*record), Reason::Forked),

                (Seed(seed), _) => match (record, facts) {
                    (Record { origin: Invite, .. }, _) => to(Held(*record), Reason::NotReserved),
                    (_, Facts { seed_age: Older, .. }) => to(Held(*record), Reason::SeedOlder),
                    (_, Facts { seed_age: Same, .. }) => to(Held(*record), Reason::SeedUnchanged),
                    (_, Facts { seed_key: Known, .. }) => to(
                        Held(Record {
                            generation: Some(seed.generation),
                            ..*record
                        }),
                        Reason::Acknowledged,
                    ),
                    (..) => to(
                        Held(Record {
                            current: seed.key,
                            previous: None,
                            recorded_at: seed.at,
                            epoch_at: seed.issued_at,
                            not_after: None,
                            generation: Some(seed.generation),
                            ..*record
                        }),
                        Reason::Reset,
                    ),
                },

                (Delete, _) => to(Deleted, Reason::Removed),
            },

            Frozen(record) => match (event, facts) {
                (
                    Redeem(_),
                    Facts {
                        token: Absent | Expired | Spent(_),
                        ..
                    },
                ) => to(Frozen(*record), Reason::TokenInvalid),
                (Redeem(_), Facts { sign: Failed, .. }) => to(Frozen(*record), Reason::SignFailed),
                (Redeem(_), _) => to(Frozen(*record), Reason::NameTaken),

                (Renew(_), _) => to(Frozen(*record), Reason::Frozen),

                (Seed(seed), _) => match (record, facts) {
                    (Record { origin: Invite, .. }, _) => to(Frozen(*record), Reason::NotReserved),
                    (_, Facts { seed_age: Older, .. }) => to(Frozen(*record), Reason::SeedOlder),
                    (_, Facts { seed_age: Same, .. }) => to(Frozen(*record), Reason::SeedUnchanged),
                    (_, Facts { seed_key: Known, .. }) => to(
                        Frozen(Record {
                            generation: Some(seed.generation),
                            ..*record
                        }),
                        Reason::Acknowledged,
                    ),
                    // Only a seed for a key the record never held clears a freeze.
                    (..) => to(
                        Held(Record {
                            current: seed.key,
                            previous: None,
                            recorded_at: seed.at,
                            epoch_at: seed.issued_at,
                            not_after: None,
                            generation: Some(seed.generation),
                            ..*record
                        }),
                        Reason::Reset,
                    ),
                },

                (Delete, _) => to(Deleted, Reason::Removed),
            },
        }
    }
}
