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
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum OptIn {
    /// `allow_deleted_name` is set.
    Allows,

    /// It is not.
    #[default]
    Refuses,
}

/// What the caller's `sign` closure returned.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Sign {
    /// A certificate.
    Signed,

    /// An error, e.g. the key does not match the invite.
    #[default]
    Failed,
}

/// Whether the key the event would certify is in the enrolled-key history.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum History {
    /// Never enrolled, under any name.
    #[default]
    New,

    /// Enrolled before, under this or another name.
    Enrolled,
}

// ---------------------------------------------------------------------------
// Token
// ---------------------------------------------------------------------------

/// One site token, by identifier.
pub(super) mod token {
    use machine::{Facts, Reason, machine};
    use uuid::Uuid;

    use super::{History, OptIn, Sign, name::Name};
    use crate::store::StoreError;

    /// Where a token is. Its row is fixed at mint; only the spender is written later.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum Token {
        /// No row: never minted, revoked, or forfeited.
        #[default]
        Absent,

        /// A row, not redeemed, `expires_at` ahead of the clock.
        Live,

        /// A row, not redeemed, `expires_at` behind the clock.
        Expired,

        /// A row redeemed by this enrollment.
        Spent(Uuid),
    }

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

    /// What the rules read besides the token.
    ///
    /// An event sets the facts its rules read; the defaults fill the others.
    #[derive(Clone, Copy, Debug, Default, Facts)]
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
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum Pin {
        /// Another `Live` token pins it.
        Outstanding,

        /// None does.
        #[default]
        Clear,
    }

    /// Whether another token has the same digest.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum Digest {
        /// Some token row holds it.
        InUse,

        /// None does.
        #[default]
        Unused,
    }

    /// Whether the minted `expires_at` is ahead of the clock.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum Expiry {
        /// Ahead.
        #[default]
        Ahead,

        /// Behind: mint does not refuse it.
        Behind,
    }

    /// Whether a mint of a held identifier repeats the held token.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum Retry {
        /// Every field equals the held row's.
        Same,

        /// Some field differs.
        #[default]
        Changed,
    }

    /// What a token event did.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
    pub(super) enum Reason {
        /// A new token was recorded.
        Minted,

        /// The same mint again: nothing changed.
        Retried,

        /// A site enrolled with the token.
        Redeemed,

        /// The token was removed.
        Revoked,

        /// The token's lifetime ended.
        Lapsed,

        /// An enrollment holds the name.
        NameTaken,

        /// The name's enrollment was deleted, and the token does not opt in to it.
        NameDeleted,

        /// Another live token pins the name.
        TokenOutstanding,

        /// Another token has the digest.
        DigestInUse,

        /// A different token has the identifier.
        IdInUse,

        /// The token is missing, spent or expired; the caller cannot tell which.
        TokenInvalid,

        /// The signed key was enrolled before, under this or another name.
        KeyReused,

        /// No certificate could be signed.
        SignFailed,

        /// No token to revoke.
        NotFound,
    }

    impl Reason {
        /// The error the store's caller gets; `None` when the reason is not a refusal, or `sign` gave its own.
        pub(super) fn error(self) -> Option<StoreError> {
            match self {
                Self::NameTaken => Some(StoreError::NameTaken),
                Self::NameDeleted => Some(StoreError::NameDeleted),
                Self::TokenOutstanding => Some(StoreError::TokenOutstanding),
                Self::DigestInUse => Some(StoreError::Backend("site token digest is already in use".to_owned())),
                Self::IdInUse => Some(StoreError::Backend("site token id is already in use".to_owned())),
                Self::TokenInvalid => Some(StoreError::TokenInvalid),
                Self::KeyReused => Some(StoreError::KeyReused),
                Self::NotFound => Some(StoreError::NotFound),
                Self::Minted | Self::Retried | Self::Redeemed | Self::Revoked | Self::Lapsed | Self::SignFailed => None,
            }
        }
    }

    machine! {
        /// The state `event` moves `state` to, given `facts`; `None` when it does not take `event`.
        pub(super) fn step(Token, Event, Facts) -> Reason;

        state Absent:
            on Mint:
                name Held | Frozen                    => stay, NameTaken
                name Deleted, opt_in Refuses          => stay, NameDeleted
                pin Outstanding                       => stay, TokenOutstanding
                digest InUse                          => stay, DigestInUse
                expiry Behind                         => Expired, Minted
                otherwise                             => Live, Minted
            on Redeem                                 => stay, TokenInvalid
            on Revoke                                 => stay, NotFound
            on Expire                                 => reject

        state Live:
            on Mint:
                retry Same                            => stay, Retried
                otherwise                             => stay, IdInUse
            on Redeem:
                // Signing comes first, so its failure never costs the site its token.
                sign Failed                           => stay, SignFailed
                name Held | Frozen                    => stay, NameTaken
                // A token that lost its name is removed, not kept for a retry.
                name Deleted, opt_in Refuses          => Absent, NameDeleted
                history Enrolled                      => stay, KeyReused
                otherwise                             => Spent, Redeemed
            on Revoke                                 => Absent, Revoked
            on Expire                                 => Expired, Lapsed

        state Expired:
            on Mint:
                retry Same                            => stay, Retried
                otherwise                             => stay, IdInUse
            on Redeem                                 => stay, TokenInvalid
            on Revoke                                 => Absent, Revoked
            on Expire                                 => reject

        // Carries the enrollment that spent it.
        state Spent(Uuid):
            on Mint:
                retry Same                            => stay, Retried
                otherwise                             => stay, IdInUse
            on Redeem                                 => stay, TokenInvalid
            // The row stays as issuance provenance.
            on Revoke                                 => stay, NotFound
            on Expire                                 => reject

        result Redeemed = event
    }
}

// ---------------------------------------------------------------------------
// Name
// ---------------------------------------------------------------------------

/// One site name.
pub(super) mod name {
    use machine::{Facts, Reason, machine};
    use uuid::Uuid;

    use super::{History, Key, OffsetDateTime, OptIn, Sign, token::Token};
    use crate::store::Refusal;

    /// Where a name is.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(in crate::store) enum Name {
        /// No record, never deleted.
        #[default]
        Free,

        /// No record, deleted before.
        Deleted,

        /// A record that admits renewals.
        Held(Record),

        /// A record frozen by a fork.
        Frozen(Record),
    }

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
    ///
    /// An event sets the facts its rules read; the defaults fill the others.
    #[derive(Clone, Copy, Debug, Default, Facts)]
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
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum ConnectsWith {
        /// The current key.
        Current,

        /// The key the current one replaced.
        Previous,

        /// Neither.
        #[default]
        Stray,
    }

    /// Which key the request asks for; the first that applies.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum AsksFor {
        /// The key it connected with.
        SameKey,

        /// The record's current key.
        Current,

        /// The record's previous key.
        Previous,

        /// Any other.
        #[default]
        Other,
    }

    /// The presented leaf's `notBefore` against the record, with `RECORD_SKEW` of slack.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum Leaf {
        /// Before `epoch_at`: from an enrollment a recovery replaced.
        BeforeEpoch,

        /// Between `epoch_at` and `recorded_at`.
        #[default]
        Within,

        /// After `recorded_at`: the database was restored.
        AfterRecord,
    }

    /// The seed's generation against the one the record applied.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum SeedAge {
        /// Lower: a rollback or a replay.
        Older,

        /// Equal.
        Same,

        /// Higher, or the record applied none.
        #[default]
        Newer,
    }

    /// Whether the record holds the seed's key.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub(super) enum SeedKey {
        /// As its current or its previous key.
        Known,

        /// As neither.
        #[default]
        Unknown,
    }

    /// What a name event did.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
    pub(super) enum Reason {
        /// A site enrolled under the name.
        Redeemed,

        /// A reserved name got its first record.
        Registered,

        /// A newer seed replaced the key and cleared any freeze.
        Reset,

        /// A newer seed for a key already held: only its generation is recorded.
        Acknowledged,

        /// The record already reflects this seed.
        SeedUnchanged,

        /// The seed is older than the one applied.
        SeedOlder,

        /// A record that is not reserved holds the name.
        NotReserved,

        /// The requested key became current.
        Rotated,

        /// The current key was signed again: only the expiry moved.
        Resigned,

        /// The record was removed and the name marked deleted.
        Removed,

        /// The token is missing, spent or expired.
        TokenInvalid,

        /// An enrollment already holds the name.
        NameTaken,

        /// The name was deleted, and the token does not opt in to it.
        NameDeleted,

        /// The key was enrolled before, under this or another name.
        KeyReused,

        /// No certificate could be signed.
        SignFailed,

        /// No record to renew.
        UnknownSite,

        /// A second holder of the identity appeared: the record is now frozen.
        Forked,

        /// An earlier fork froze the record.
        Frozen,

        /// The presented leaf is from before this incarnation of the record.
        Superseded,

        /// The presented leaf is newer than the record, as after a restored database.
        RecordBehind,

        /// No enrollment to delete.
        NotFound,
    }

    impl Reason {
        /// Why a renewal was refused; `None` when it was not, or `sign` gave its own error.
        pub(super) fn refusal(self) -> Option<Refusal> {
            match self {
                Self::UnknownSite => Some(Refusal::UnknownSite),
                Self::KeyReused => Some(Refusal::KeyReused),
                Self::Forked => Some(Refusal::Forked),
                Self::Frozen => Some(Refusal::Frozen),
                Self::Superseded => Some(Refusal::Superseded),
                Self::RecordBehind => Some(Refusal::RecordBehind),
                Self::Rotated
                | Self::Resigned
                | Self::SignFailed
                | Self::Redeemed
                | Self::Registered
                | Self::Reset
                | Self::Acknowledged
                | Self::SeedUnchanged
                | Self::SeedOlder
                | Self::NotReserved
                | Self::Removed
                | Self::TokenInvalid
                | Self::NameTaken
                | Self::NameDeleted
                | Self::NotFound => None,
            }
        }
    }

    machine! {
        /// The state `event` moves `state` to, given `facts`.
        pub(super) fn step(Name, Event, Facts) -> Reason;

        state Free:
            on Redeem:
                token Absent | Expired | Spent => stay, TokenInvalid
                sign Failed                    => stay, SignFailed
                history Enrolled               => stay, KeyReused
                otherwise                      => Held, Redeemed
            on Seed                            => Held, Registered
            on Renew                           => stay, UnknownSite
            on Delete                          => stay, NotFound

        state Deleted:
            on Redeem:
                token Absent | Expired | Spent => stay, TokenInvalid
                sign Failed                    => stay, SignFailed
                opt_in Refuses                 => stay, NameDeleted
                history Enrolled               => stay, KeyReused
                otherwise                      => Held, Redeemed
            // A seed does not read the deleted names.
            on Seed                            => Held, Registered
            on Renew                           => stay, UnknownSite
            on Delete                          => stay, NotFound

        state Held(Record):
            on Redeem:
                token Absent | Expired | Spent => stay, TokenInvalid
                sign Failed                    => stay, SignFailed
                otherwise                      => stay, NameTaken

            on Renew:
                // The request names a key the record already holds, or one enrolled before.
                asks_for SameKey                          => stay, KeyReused
                connects_with Current, asks_for Previous  => stay, KeyReused
                connects_with Current, history Enrolled   => stay, KeyReused

                // The current key rotates.
                connects_with Current, sign Failed        => stay, SignFailed
                connects_with Current                     => Held, Rotated

                // The replaced key retries a renewal whose response was lost.
                connects_with Previous, asks_for Current, sign Failed => stay, SignFailed
                connects_with Previous, asks_for Current  => Held, Resigned

                // Any other leaf: from another incarnation, or a second holder.
                leaf BeforeEpoch                          => stay, Superseded
                leaf AfterRecord                          => stay, RecordBehind
                otherwise                                 => Frozen, Forked

            on Seed:
                old.origin Invite              => stay, NotReserved
                seed_age Older                 => stay, SeedOlder
                seed_age Same                  => stay, SeedUnchanged
                seed_key Known                 => Held, Acknowledged
                otherwise                      => Held, Reset

            on Delete                          => Deleted, Removed

        state Frozen(Record):
            on Redeem:
                token Absent | Expired | Spent => stay, TokenInvalid
                sign Failed                    => stay, SignFailed
                otherwise                      => stay, NameTaken

            on Renew                           => stay, Frozen

            on Seed:
                old.origin Invite              => stay, NotReserved
                seed_age Older                 => stay, SeedOlder
                seed_age Same                  => stay, SeedUnchanged
                seed_key Known                 => Frozen, Acknowledged
                // Only a seed for a key the record never held clears a freeze.
                otherwise                      => Held, Reset

            on Delete                          => Deleted, Removed

        // A token enrolls the site.
        result Redeemed:
            id          = event.id
            origin      = Origin::Invite
            current     = event.key
            previous    = None
            recorded_at = event.at
            epoch_at    = event.at
            not_after   = event.not_after
            generation  = None

        // Bootstrap vouches for a name with no record.
        result Registered:
            id          = event.id
            origin      = Origin::Bootstrap
            current     = event.key
            previous    = None
            recorded_at = event.at
            epoch_at    = event.issued_at
            not_after   = None
            generation  = Some(event.generation)

        // The requested key becomes current.
        result Rotated:
            current     = event.key
            previous    = Some(old.current)
            recorded_at = event.at
            not_after   = event.not_after

        // Same keys, a new certificate.
        result Resigned:
            not_after   = event.not_after

        // Only the seed's generation is recorded.
        result Acknowledged:
            generation  = Some(event.generation)

        // The record starts over with the seed's key.
        result Reset:
            current     = event.key
            previous    = None
            recorded_at = event.at
            epoch_at    = event.issued_at
            not_after   = None
            generation  = Some(event.generation)
    }
}
