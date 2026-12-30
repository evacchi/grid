//! Runs the name's rules on a store's record.
//!
//! ```text
//! store reads       run                               store writes
//! Name -----------> name::step(state, event, facts) -> Name, result
//!                        | SignFailed?
//!                        +--> sign, then step again
//! ```
//!
//! The first step assumes signing fails. Any answer but `SignFailed` settles the
//! request without a certificate, so the rules alone say when one is signed.

use std::cmp::Ordering;

use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    History, Key, OptIn, Sign,
    name::{self, AsksFor, ConnectsWith, Leaf, SeedAge, SeedKey},
    token::Token,
};
use crate::store::{
    EnrollmentRecord, Held, Issued, Refusal, RenewAction, Renewal, Renewed, SeedRecord, Seeded, StoreError,
    renewal::RECORD_SKEW,
};

/// What a request did to a name.
#[derive(Debug)]
pub(in crate::store) struct Ran<T> {
    /// The name as the store must keep it, whatever the result.
    pub(in crate::store) after: name::Name,

    /// What the caller is told.
    pub(in crate::store) result: Result<T, StoreError>,
}

/// Renew a certificate for `before`, signing only when the rules reach it.
pub(in crate::store) fn renew<F>(
    before: &name::Name,
    renewal: &Renewal,
    (history, at): (History, OffsetDateTime),
    sign: F,
) -> Result<Ran<Renewed>, StoreError>
where
    F: FnOnce() -> Result<Issued, StoreError>,
{
    let key = Key::parse(&renewal.requested_key)?;
    let presented = Key::parse(&renewal.presented_key)?;
    let read = renew_facts(before, (presented, key), renewal.presented_not_before);
    let step = |signed, not_after| {
        let facts = name::Facts {
            sign: signed,
            history,
            ..read
        };
        let event = name::Event::Renew(name::Request { key, not_after, at });
        name::step(before, event, facts).ok_or_else(untaken)
    };

    let unsigned = step(Sign::Failed, None)?;
    let answer = if unsigned.reason == name::Reason::SignFailed {
        sign()
    } else {
        Err(refused(unsigned.reason))
    };
    let issued = match answer {
        Ok(issued) => issued,
        Err(error) => {
            return Ok(Ran {
                after: unsigned.state,
                result: Err(error),
            });
        },
    };

    let signed = step(Sign::Signed, issued.not_after())?;
    let action = if signed.reason == name::Reason::Rotated {
        RenewAction::Rotate
    } else if signed.reason == name::Reason::Resigned {
        RenewAction::Resign
    } else {
        return Err(refused(signed.reason));
    };
    let record = before.record().ok_or_else(untaken)?;

    Ok(Ran {
        after: signed.state,
        result: Ok(Renewed {
            id: record.id,
            action,
            replaced_key: record.current.hex(),
            issued,
        }),
    })
}

/// Apply a seed to `before`.
pub(in crate::store) fn seed(
    before: &name::Name,
    seed: &SeedRecord,
    at: OffsetDateTime,
) -> Result<(name::Name, Seeded), StoreError> {
    let key = Key::parse(&seed.key_sha256)?;
    let event = name::Event::Seed(name::Seeding {
        id: Uuid::new_v4(),
        key,
        generation: seed.generation,
        issued_at: seed.issued_at,
        at,
    });
    let next = name::step(before, event, seed_facts(before, (key, seed.generation))).ok_or_else(untaken)?;

    let seeded = match (next.reason, before.record()) {
        (name::Reason::Registered, _) => Seeded::Registered,
        (name::Reason::Reset, Some(record)) => Seeded::Reset {
            replaced_key: record.current.hex(),
        },
        (name::Reason::Acknowledged, _) => Seeded::Acknowledged,
        (name::Reason::SeedUnchanged, _) => Seeded::Unchanged,
        (name::Reason::SeedOlder, _) => Seeded::Older,
        (name::Reason::NotReserved, _) => Seeded::NotReserved,
        _ => return Err(untaken()),
    };

    Ok((next.state, seeded))
}

impl Key {
    /// Read the lowercase hex a store or a request spells a key in.
    pub(in crate::store) fn parse(text: &str) -> Result<Self, StoreError> {
        let mut bytes = [0; 32];
        for (place, byte) in bytes.iter_mut().enumerate() {
            let start = place.saturating_mul(2);
            *byte = text
                .get(start..start.saturating_add(2))
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(malformed)?;
        }

        // Only the spelling `hex` writes is a key: no sign, upper case or trailing text.
        let key = Self(bytes);
        (key.hex() == text).then_some(key).ok_or_else(malformed)
    }

    /// The lowercase hex [`Self::parse`] reads.
    pub(in crate::store) fn hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl name::Name {
    /// The name's record, if it has one.
    pub(in crate::store) fn record(&self) -> Option<&name::Record> {
        match self {
            Self::Free | Self::Deleted => None,
            Self::Held(record) | Self::Frozen(record) => Some(record),
        }
    }

    /// The record as a grid-admin reads it, given when it last took a new key.
    pub(in crate::store) fn enrollment(&self, renewed_at: Option<OffsetDateTime>) -> Option<EnrollmentRecord> {
        let record = self.record()?;

        Some(EnrollmentRecord {
            held: Held {
                id: record.id,
                current_key: record.current.hex(),
                previous_key: record.previous.map(Key::hex),
                recorded_at: record.recorded_at,
                epoch_at: record.epoch_at,
                frozen: matches!(self, Self::Frozen(_)),
                seed_generation: record.generation,
            },
            reserved: record.origin == name::Origin::Bootstrap,
            renewed_at,
            not_after: record.not_after,
        })
    }
}

/// Facts for an event that reads none; an event sets those its rules read.
pub(super) fn name_facts() -> name::Facts {
    name::Facts {
        token: Token::Absent,
        opt_in: OptIn::Refuses,
        sign: Sign::Failed,
        history: History::New,
        connects_with: ConnectsWith::Stray,
        asks_for: AsksFor::Other,
        leaf: Leaf::Within,
        seed_age: SeedAge::Newer,
        seed_key: SeedKey::Unknown,
    }
}

/// The rules answered in a way the store has no result for: a bug, not a refusal.
pub(super) fn untaken() -> StoreError {
    StoreError::Backend("the lifecycle rules do not cover this request".to_owned())
}

/// A key that is not lowercase hex SHA-256, which no store or request writes.
fn malformed() -> StoreError {
    StoreError::Backend("a key is not a SHA-256 digest".to_owned())
}

/// What the renew rules read, but for signing and the enrolled history.
fn renew_facts(before: &name::Name, (presented, requested): (Key, Key), not_before: OffsetDateTime) -> name::Facts {
    let Some(record) = before.record() else {
        return name_facts();
    };

    name::Facts {
        connects_with: match presented {
            key if key == record.current => ConnectsWith::Current,
            key if Some(key) == record.previous => ConnectsWith::Previous,
            _ => ConnectsWith::Stray,
        },
        asks_for: match requested {
            key if key == presented => AsksFor::SameKey,
            key if key == record.current => AsksFor::Current,
            key if Some(key) == record.previous => AsksFor::Previous,
            _ => AsksFor::Other,
        },
        leaf: match not_before {
            from if from.saturating_add(RECORD_SKEW) < record.epoch_at => Leaf::BeforeEpoch,
            from if from > record.recorded_at.saturating_add(RECORD_SKEW) => Leaf::AfterRecord,
            _ => Leaf::Within,
        },
        ..name_facts()
    }
}

/// What the seed rules read.
fn seed_facts(before: &name::Name, (key, generation): (Key, u64)) -> name::Facts {
    let Some(record) = before.record() else {
        return name_facts();
    };
    let known = key == record.current || Some(key) == record.previous;

    name::Facts {
        // A record that applied no seed orders before every generation.
        seed_age: match record.generation.cmp(&Some(generation)) {
            Ordering::Greater => SeedAge::Older,
            Ordering::Equal => SeedAge::Same,
            Ordering::Less => SeedAge::Newer,
        },
        seed_key: if known { SeedKey::Known } else { SeedKey::Unknown },
        ..name_facts()
    }
}

/// The error a refused renewal returns.
fn refused(reason: name::Reason) -> StoreError {
    let refusal = match reason {
        name::Reason::UnknownSite => Refusal::UnknownSite,
        name::Reason::KeyReused => Refusal::KeyReused,
        name::Reason::Forked => Refusal::Forked,
        name::Reason::Frozen => Refusal::Frozen,
        name::Reason::Superseded => Refusal::Superseded,
        name::Reason::RecordBehind => Refusal::RecordBehind,
        name::Reason::Redeemed
        | name::Reason::Registered
        | name::Reason::Reset
        | name::Reason::Acknowledged
        | name::Reason::SeedUnchanged
        | name::Reason::SeedOlder
        | name::Reason::NotReserved
        | name::Reason::Rotated
        | name::Reason::Resigned
        | name::Reason::Removed
        | name::Reason::TokenInvalid
        | name::Reason::NameTaken
        | name::Reason::NameDeleted
        | name::Reason::SignFailed
        | name::Reason::NotFound => return untaken(),
    };

    refusal.into()
}
