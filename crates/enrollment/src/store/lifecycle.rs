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
#![expect(dead_code, reason = "a spec with no caller until the differential test")]

use time::OffsetDateTime;

/// A public key, as its SHA-256.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Key(pub(super) [u8; 32]);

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
    pub(super) enum Name {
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
    pub(super) struct Record {
        /// The record's identifier, kept across renewals and seed resets.
        pub(super) id: Uuid,

        /// Who created the record.
        pub(super) origin: Origin,

        /// The key the latest issued leaf certifies.
        pub(super) current: Key,

        /// The key it replaced, kept so a renewal whose response was lost can retry.
        pub(super) previous: Option<Key>,

        /// When the record last took a new key.
        pub(super) recorded_at: OffsetDateTime,

        /// When this incarnation of the record began: its insert, or a seed reset.
        pub(super) epoch_at: OffsetDateTime,

        /// When the latest certificate issued for the name expires.
        pub(super) not_after: Option<OffsetDateTime>,

        /// The last bootstrap seed applied.
        pub(super) generation: Option<u64>,
    }

    /// Who created a record; fixed for the record's life.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Origin {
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

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::{History, Key, OptIn, Sign, name, token};
    use crate::store::{
        Inner, Issued, MemoryStore, NewSiteToken, StoreError, TokenRow,
        renewal::{Held, RECORD_SKEW, Refusal, RenewAction, Renewal, SeedRecord, Seeded},
    };

    #[test]
    fn mints_agree_with_the_memory_store() {
        let mut cases = 0_u32;
        for (token, name) in states() {
            for opt_in in OPT_INS {
                for pin in [token::Pin::Outstanding, token::Pin::Clear] {
                    for digest in [token::Digest::InUse, token::Digest::Unused] {
                        for expiry in [token::Expiry::Ahead, token::Expiry::Behind] {
                            for retry in [token::Retry::Same, token::Retry::Changed] {
                                let store = holding(token, name, opt_in);
                                let mut inner = store.snapshot();
                                if pin == token::Pin::Outstanding {
                                    hold(&mut inner, row("rival", SITE, store.now().saturating_add(HOUR), opt_in));
                                }
                                if digest == token::Digest::InUse && token == token::Token::Absent {
                                    hold(&mut inner, row(DIGEST, "elsewhere", store.now(), opt_in));
                                }
                                let held = inner.tokens.get(&TOKEN).cloned();
                                store.restore(inner);

                                let expires_at = held.map_or_else(
                                    || match expiry {
                                        token::Expiry::Ahead => store.now().saturating_add(HOUR),
                                        token::Expiry::Behind => store.now().saturating_sub(HOUR),
                                    },
                                    |row| row.expires_at,
                                );
                                let new = NewSiteToken {
                                    token_id: Some(TOKEN),
                                    token_sha256: DIGEST.to_owned(),
                                    public_key_sha256: None,
                                    site_name: SITE.to_owned(),
                                    grid_network_ref: String::new(),
                                    issued_by: match retry {
                                        token::Retry::Same => String::new(),
                                        token::Retry::Changed => "another operator".to_owned(),
                                    },
                                    expires_at,
                                    allow_deleted_name: opt_in == OptIn::Allows,
                                };
                                let wanted = match store.mint_site_token(new) {
                                    Ok(_) if token == token::Token::Absent => token::Reason::Minted,
                                    Ok(_) => token::Reason::Retried,
                                    Err(error) => refusal(&error),
                                };

                                let facts = token::Facts {
                                    pin,
                                    digest,
                                    expiry,
                                    retry,
                                    ..token_facts(name, opt_in)
                                };
                                let case = format!("{token:?}, {name:?}, {facts:?}");
                                assert_eq!(
                                    token::step(&token, token::Event::Mint, facts)
                                        .map(|next| (next.state, next.reason)),
                                    Some((held_token(&store), wanted)),
                                    "{case}"
                                );
                                assert_eq!(projected(&store.snapshot()), name, "a mint leaves the name: {case}");
                                cases = cases.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 512, "every combination ran");
    }

    #[test]
    fn redeems_agree_with_the_memory_store_in_both_machines() {
        let (certificate, not_after) = leaf();
        let mut cases = 0_u32;
        for (token, name) in states() {
            for opt_in in OPT_INS {
                for sign in [Sign::Signed, Sign::Failed] {
                    for history in [History::New, History::Enrolled] {
                        let store = holding(token, name, opt_in);
                        let mut inner = store.snapshot();
                        if history == History::Enrolled {
                            inner.enrolled_keys.insert(OTHER.to_owned());
                        }
                        let mut enrolled = inner.enrolled_keys.clone();
                        store.restore(inner);

                        let result = store.redeem_and_issue(DIGEST, |_pin| match sign {
                            Sign::Signed => Ok(cert(OTHER, &certificate)),
                            Sign::Failed => Err(StoreError::KeyMismatch),
                        });
                        let (id, wanted) = match result {
                            Ok((id, _)) => (id, token::Reason::Redeemed),
                            Err(error) => (Uuid::nil(), refusal(&error)),
                        };
                        let after = store.snapshot();

                        let token_facts = token::Facts {
                            sign,
                            history,
                            ..token_facts(name, opt_in)
                        };
                        let name_facts = name::Facts {
                            token,
                            opt_in,
                            sign,
                            history,
                            ..base()
                        };
                        let enrollment = name::Enrollment {
                            id,
                            key: key(OTHER),
                            not_after,
                            at: clock(&projected(&after)),
                        };
                        let case = format!("{token:?}, {name:?}, {opt_in:?}, {sign:?}, {history:?}");
                        assert_eq!(
                            token::step(&token, token::Event::Redeem(id), token_facts)
                                .map(|next| (next.state, next.reason)),
                            Some((held_token(&store), wanted)),
                            "token: {case}"
                        );
                        assert_eq!(
                            name::step(&name, name::Event::Redeem(enrollment), name_facts)
                                .map(|next| (next.state, next.reason.code())),
                            Some((projected(&after), wanted.code())),
                            "name: {case}"
                        );
                        if wanted == token::Reason::Redeemed {
                            enrolled.insert(OTHER.to_owned());
                        }
                        assert_eq!(after.enrolled_keys, enrolled, "only a redeem enrolls the key: {case}");
                        cases = cases.saturating_add(1);
                    }
                }
            }
        }
        assert_eq!(cases, 128, "every combination ran");
    }

    #[test]
    fn revokes_and_expiry_agree_with_the_memory_store() {
        for (token, name) in states() {
            let facts = token_facts(name, OptIn::Refuses);

            let store = holding(token, name, OptIn::Refuses);
            let wanted = store
                .revoke_site_token(TOKEN)
                .map_or_else(|error| refusal(&error), |()| token::Reason::Revoked);
            assert_eq!(
                token::step(&token, token::Event::Revoke, facts).map(|next| (next.state, next.reason)),
                Some((held_token(&store), wanted)),
                "revoke {token:?}, {name:?}"
            );

            let aged = holding(token, name, OptIn::Refuses);
            aged.advance(HOUR.saturating_mul(2));
            let expired = token::step(&token, token::Event::Expire, facts).map(|next| next.state);
            assert_eq!(
                expired.unwrap_or(token),
                held_token(&aged),
                "the clock passes {token:?}"
            );
            assert_eq!(
                expired.is_some(),
                token == token::Token::Live,
                "only a live token expires"
            );
        }
    }

    #[test]
    fn deletes_agree_with_the_memory_store() {
        for (token, name) in states() {
            let store = holding(token, name, OptIn::Refuses);
            let wanted = store
                .delete_enrollment(SITE)
                .map_or(name::Reason::NotFound, |()| name::Reason::Removed);

            assert_eq!(
                name::step(&name, name::Event::Delete, base()).map(|next| (next.state, next.reason)),
                Some((projected(&store.snapshot()), wanted)),
                "delete {name:?}"
            );
            assert_eq!(held_token(&store), token, "a delete leaves the token");
        }
    }

    #[test]
    fn renewals_agree_with_the_memory_store() {
        let (certificate, not_after) = leaf();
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
                        for enrolled in [false, true] {
                            for not_before in times {
                                let held = Held {
                                    frozen,
                                    recorded_at: recorded,
                                    ..Held::new(Uuid::nil(), CURRENT.to_owned(), previous.map(str::to_owned), epoch)
                                };
                                let renewal = Renewal {
                                    site_name: SITE.to_owned(),
                                    presented_key: presented.to_owned(),
                                    requested_key: requested.to_owned(),
                                    presented_not_before: not_before,
                                };
                                let history: HashSet<String> = if enrolled {
                                    KEYS.iter().map(|&key| key.to_owned()).collect()
                                } else {
                                    HashSet::from([CURRENT.to_owned()])
                                };
                                let store = MemoryStore::default();
                                store.restore(Inner {
                                    issued_names: HashMap::from([(SITE.to_owned(), (held.clone(), false))]),
                                    enrolled_keys: history.clone(),
                                    ..Inner::default()
                                });

                                let result = store.renew_and_issue(&renewal, || Ok(cert(requested, &certificate)));
                                let wanted = match result {
                                    Ok(renewed) if renewed.action == RenewAction::Rotate => name::Reason::Rotated,
                                    Ok(_) => name::Reason::Resigned,
                                    Err(StoreError::Refused(Refusal::KeyReused)) => name::Reason::KeyReused,
                                    Err(StoreError::Refused(Refusal::Forked)) => name::Reason::Forked,
                                    Err(StoreError::Refused(Refusal::Frozen)) => name::Reason::Frozen,
                                    Err(StoreError::Refused(Refusal::Superseded)) => name::Reason::Superseded,
                                    Err(StoreError::Refused(Refusal::RecordBehind)) => name::Reason::RecordBehind,
                                    Err(_) => name::Reason::UnknownSite,
                                };
                                let after = projected(&store.snapshot());

                                let facts = name::Facts {
                                    history: if history.contains(requested) {
                                        History::Enrolled
                                    } else {
                                        History::New
                                    },
                                    ..renew_facts(&held, &renewal)
                                };
                                let request = name::Request {
                                    key: key(requested),
                                    not_after,
                                    at: clock(&after),
                                };
                                let before = state(&held, false, None);
                                let stepped = name::step(&before, name::Event::Renew(request), facts);

                                assert_eq!(
                                    stepped.map(|next| (next.state, next.reason)),
                                    Some((after, wanted)),
                                    "presented {presented}, requested {requested}, previous {previous:?}, \
                                     frozen {frozen}, enrolled {enrolled}, notBefore {not_before}"
                                );
                                cases = cases.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 640, "every combination ran");
    }

    #[test]
    fn seeds_agree_with_the_memory_store() {
        let epoch = OffsetDateTime::UNIX_EPOCH.saturating_add(Duration::days(100));
        let issued_at = epoch.saturating_add(Duration::days(7));
        let mut cases = 0_u32;
        for reserved in [false, true] {
            for applied in [None, Some(5)] {
                for generation in [4, 5, 6] {
                    for seeded in [CURRENT, PREVIOUS, OTHER] {
                        for previous in [Some(PREVIOUS), None] {
                            for frozen in [false, true] {
                                let held = Held {
                                    frozen,
                                    seed_generation: applied,
                                    ..Held::new(Uuid::nil(), CURRENT.to_owned(), previous.map(str::to_owned), epoch)
                                };
                                let seed = SeedRecord {
                                    site_name: SITE.to_owned(),
                                    key_sha256: seeded.to_owned(),
                                    generation,
                                    issued_at,
                                };
                                let store = MemoryStore::default();
                                store.restore(Inner {
                                    issued_names: HashMap::from([(SITE.to_owned(), (held.clone(), reserved))]),
                                    not_after: HashMap::from([(SITE.to_owned(), epoch)]),
                                    ..Inner::default()
                                });

                                let wanted = match store.seed_reserved(&seed) {
                                    Ok(Seeded::Registered) => name::Reason::Registered,
                                    Ok(Seeded::Reset { .. }) => name::Reason::Reset,
                                    Ok(Seeded::Acknowledged) => name::Reason::Acknowledged,
                                    Ok(Seeded::Unchanged) => name::Reason::SeedUnchanged,
                                    Ok(Seeded::Older) => name::Reason::SeedOlder,
                                    Ok(Seeded::NotReserved) | Err(_) => name::Reason::NotReserved,
                                };
                                let after = projected(&store.snapshot());

                                let before = state(&held, reserved, Some(epoch));
                                let event = name::Event::Seed(seeding(&seed, &after));
                                let stepped = name::step(&before, event, seed_facts(&held, &seed));

                                assert_eq!(
                                    stepped.map(|next| (next.state, next.reason)),
                                    Some((after, wanted)),
                                    "reserved {reserved}, applied {applied:?}, seed {generation}, key {seeded}, \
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
    fn a_seed_registers_a_free_and_a_deleted_name() {
        let seed = SeedRecord {
            site_name: SITE.to_owned(),
            key_sha256: OTHER.to_owned(),
            generation: 1,
            issued_at: OffsetDateTime::UNIX_EPOCH,
        };
        for (before, deleted) in [(name::Name::Free, false), (name::Name::Deleted, true)] {
            let store = MemoryStore::default();
            store.restore(Inner {
                deleted_names: if deleted {
                    HashSet::from([SITE.to_owned()])
                } else {
                    HashSet::new()
                },
                ..Inner::default()
            });

            let seeded = store.seed_reserved(&seed).ok();
            let after = projected(&store.snapshot());
            let event = name::Event::Seed(seeding(&seed, &after));
            let stepped = name::step(&before, event, base());

            assert_eq!(seeded, Some(Seeded::Registered), "{before:?} registers");
            assert_eq!(
                stepped.map(|next| (next.state, next.reason)),
                Some((after, name::Reason::Registered)),
                "{before:?}"
            );
        }
    }

    #[test]
    fn the_rules_tabulate() {
        assert!(!name::table().is_empty(), "the name step has rules");
        assert!(!token::table().is_empty(), "the token step has rules");
        assert!(name::MERMAID.contains("Held --> Frozen"), "a fork freezes");
        assert!(token::MERMAID.contains("Live --> Spent"), "a redeem spends");
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// The site every case is about.
    const SITE: &str = "site";

    /// The record's current key.
    const CURRENT: &str = "current";

    /// The key the current one replaced.
    const PREVIOUS: &str = "previous";

    /// A key the record never held.
    const OTHER: &str = "other";

    /// Every key a request can present or ask for.
    const KEYS: [&str; 4] = [CURRENT, PREVIOUS, OTHER, "another"];

    /// The spec's key for a store key: its position in [`KEYS`].
    fn key(label: &str) -> Key {
        let position = KEYS.iter().position(|&known| known == label).unwrap_or(KEYS.len());
        Key([u8::try_from(position).unwrap_or(u8::MAX); 32])
    }

    /// The token every case is about.
    const TOKEN: Uuid = Uuid::from_u128(1);

    /// Its digest.
    const DIGEST: &str = "digest";

    /// How far from the clock a token expires.
    const HOUR: Duration = Duration::HOUR;

    /// Both token policies on a deleted name.
    const OPT_INS: [OptIn; 2] = [OptIn::Allows, OptIn::Refuses];

    /// Every pair of a token state and a name state.
    fn states() -> Vec<(token::Token, name::Name)> {
        let at = OffsetDateTime::UNIX_EPOCH;
        let held = Held::new(Uuid::nil(), CURRENT.to_owned(), None, at);
        let frozen = Held {
            frozen: true,
            ..held.clone()
        };
        let names = [
            name::Name::Free,
            name::Name::Deleted,
            state(&held, false, None),
            state(&frozen, false, None),
        ];

        [
            token::Token::Absent,
            token::Token::Live,
            token::Token::Expired,
            token::Token::Spent(Uuid::from_u128(2)),
        ]
        .into_iter()
        .flat_map(|token| names.map(|name| (token, name)))
        .collect()
    }

    /// A store holding [`TOKEN`] in `token` and [`SITE`] in `name`.
    fn holding(token: token::Token, name: name::Name, opt_in: OptIn) -> MemoryStore {
        let store = MemoryStore::default();
        let mut inner = Inner::default();
        match name {
            name::Name::Free => {},
            name::Name::Deleted => {
                inner.deleted_names.insert(SITE.to_owned());
            },
            name::Name::Held(record) | name::Name::Frozen(record) => {
                let held = Held {
                    frozen: matches!(name, name::Name::Frozen(_)),
                    ..Held::new(record.id, CURRENT.to_owned(), None, record.recorded_at)
                };
                inner.issued_names.insert(SITE.to_owned(), (held, false));
                inner.enrolled_keys.insert(CURRENT.to_owned());
            },
        }

        let live = row(DIGEST, SITE, store.now().saturating_add(HOUR), opt_in);
        let held = match token {
            token::Token::Absent => None,
            token::Token::Live => Some(live),
            token::Token::Expired => Some(TokenRow {
                expires_at: store.now().saturating_sub(HOUR),
                ..live
            }),
            token::Token::Spent(enrollment) => Some(TokenRow {
                redeemed_by: Some(enrollment),
                ..live
            }),
        };
        if let Some(held) = held {
            inner.by_digest.insert(held.token_sha256.clone(), TOKEN);
            inner.tokens.insert(TOKEN, held);
        }

        store.restore(inner);
        store
    }

    /// An unredeemed token row.
    fn row(digest: &str, site_name: &str, expires_at: OffsetDateTime, opt_in: OptIn) -> TokenRow {
        TokenRow {
            token_sha256: digest.to_owned(),
            public_key_sha256: None,
            site_name: site_name.to_owned(),
            grid_network_ref: String::new(),
            issued_by: String::new(),
            expires_at,
            allow_deleted_name: opt_in == OptIn::Allows,
            redeemed_by: None,
        }
    }

    /// Add another token to a store's state.
    fn hold(inner: &mut Inner, row: TokenRow) {
        let id = Uuid::new_v4();
        inner.by_digest.insert(row.token_sha256.clone(), id);
        inner.tokens.insert(id, row);
    }

    /// The spec's state for [`TOKEN`] in a store.
    fn held_token(store: &MemoryStore) -> token::Token {
        match store.snapshot().tokens.get(&TOKEN) {
            None => token::Token::Absent,
            Some(TokenRow {
                redeemed_by: Some(enrollment),
                ..
            }) => token::Token::Spent(*enrollment),
            Some(row) if row.expires_at > store.now() => token::Token::Live,
            Some(_) => token::Token::Expired,
        }
    }

    /// Token facts for a pinned name and policy; a case sets the others it varies.
    fn token_facts(name: name::Name, opt_in: OptIn) -> token::Facts {
        token::Facts {
            name,
            opt_in,
            pin: token::Pin::Clear,
            digest: token::Digest::Unused,
            expiry: token::Expiry::Ahead,
            retry: token::Retry::Same,
            sign: Sign::Signed,
            history: History::New,
        }
    }

    /// The token rule's name for a store error.
    fn refusal(error: &StoreError) -> token::Reason {
        match error {
            StoreError::NotFound => token::Reason::NotFound,
            StoreError::NameTaken => token::Reason::NameTaken,
            StoreError::TokenOutstanding => token::Reason::TokenOutstanding,
            StoreError::NameDeleted => token::Reason::NameDeleted,
            StoreError::KeyReused => token::Reason::KeyReused,
            StoreError::KeyMismatch => token::Reason::SignFailed,
            StoreError::TokenInvalid => token::Reason::TokenInvalid,
            StoreError::Backend(message) if message == token::Reason::DigestInUse.message() => {
                token::Reason::DigestInUse
            },
            StoreError::Backend(message) if message == token::Reason::IdInUse.message() => token::Reason::IdInUse,
            StoreError::Backend(_) | StoreError::Refused(_) => std::process::abort(),
        }
    }

    /// A signed certificate and when it expires.
    fn leaf() -> (String, Option<OffsetDateTime>) {
        let ca = certs::generate_ca("grid-ca").unwrap_or_else(|_| std::process::abort());
        let leaf = certs::generate_dns_cert(&ca, SITE, SITE).unwrap_or_else(|_| std::process::abort());
        let (_from, until) = certs::cert_validity(&leaf.cert_pem).unwrap_or_else(|_| std::process::abort());

        (leaf.cert_pem, Some(until))
    }

    /// An issued `certificate`, recorded as certifying `key`.
    fn cert(key: &str, certificate: &str) -> Issued {
        Issued {
            site_name: String::new(),
            certificate: certificate.to_owned(),
            spiffe_id: String::new(),
            public_key_sha256: key.to_owned(),
        }
    }

    /// The spec's state for a store record.
    fn state(held: &Held, reserved: bool, not_after: Option<OffsetDateTime>) -> name::Name {
        let record = name::Record {
            id: held.id,
            origin: if reserved {
                name::Origin::Bootstrap
            } else {
                name::Origin::Invite
            },
            current: key(&held.current_key),
            previous: held.previous_key.as_deref().map(key),
            recorded_at: held.recorded_at,
            epoch_at: held.epoch_at,
            not_after,
            generation: held.seed_generation,
        };

        if held.frozen {
            name::Name::Frozen(record)
        } else {
            name::Name::Held(record)
        }
    }

    /// The spec's state for [`SITE`] in a store.
    fn projected(inner: &Inner) -> name::Name {
        match inner.issued_names.get(SITE) {
            Some((held, reserved)) => state(held, *reserved, inner.not_after.get(SITE).copied()),
            None if inner.deleted_names.contains(SITE) => name::Name::Deleted,
            None => name::Name::Free,
        }
    }

    /// The clock the store wrote with, read back from the record.
    fn clock(after: &name::Name) -> OffsetDateTime {
        match after {
            name::Name::Held(record) | name::Name::Frozen(record) => record.recorded_at,
            name::Name::Free | name::Name::Deleted => OffsetDateTime::UNIX_EPOCH,
        }
    }

    /// The seed event, with the identifier and clock the store used.
    fn seeding(seed: &SeedRecord, after: &name::Name) -> name::Seeding {
        let id = match after {
            name::Name::Held(record) | name::Name::Frozen(record) => record.id,
            name::Name::Free | name::Name::Deleted => Uuid::nil(),
        };

        name::Seeding {
            id,
            key: key(&seed.key_sha256),
            generation: seed.generation,
            issued_at: seed.issued_at,
            at: clock(after),
        }
    }

    /// Facts no renew or seed rule reads.
    fn base() -> name::Facts {
        name::Facts {
            token: token::Token::Absent,
            opt_in: OptIn::Refuses,
            sign: Sign::Signed,
            history: History::New,
            connects_with: name::ConnectsWith::Stray,
            asks_for: name::AsksFor::Other,
            leaf: name::Leaf::Within,
            seed_age: name::SeedAge::Newer,
            seed_key: name::SeedKey::Unknown,
        }
    }

    /// What the renew rules read from a record and a request.
    fn renew_facts(held: &Held, renewal: &Renewal) -> name::Facts {
        let previous = held.previous_key.as_ref();
        let connects_with = if renewal.presented_key == held.current_key {
            name::ConnectsWith::Current
        } else if previous == Some(&renewal.presented_key) {
            name::ConnectsWith::Previous
        } else {
            name::ConnectsWith::Stray
        };
        let asks_for = if renewal.requested_key == renewal.presented_key {
            name::AsksFor::SameKey
        } else if renewal.requested_key == held.current_key {
            name::AsksFor::Current
        } else if previous == Some(&renewal.requested_key) {
            name::AsksFor::Previous
        } else {
            name::AsksFor::Other
        };
        let leaf = if renewal.presented_not_before.saturating_add(RECORD_SKEW) < held.epoch_at {
            name::Leaf::BeforeEpoch
        } else if renewal.presented_not_before > held.recorded_at.saturating_add(RECORD_SKEW) {
            name::Leaf::AfterRecord
        } else {
            name::Leaf::Within
        };

        name::Facts {
            connects_with,
            asks_for,
            leaf,
            ..base()
        }
    }

    /// What the seed rules read from a record and a seed.
    fn seed_facts(held: &Held, seed: &SeedRecord) -> name::Facts {
        let seed_age = match held.seed_generation {
            Some(applied) if applied > seed.generation => name::SeedAge::Older,
            Some(applied) if applied == seed.generation => name::SeedAge::Same,
            _ => name::SeedAge::Newer,
        };
        let known = held.current_key == seed.key_sha256 || held.previous_key.as_ref() == Some(&seed.key_sha256);

        name::Facts {
            seed_age,
            seed_key: if known {
                name::SeedKey::Known
            } else {
                name::SeedKey::Unknown
            },
            ..base()
        }
    }
}
