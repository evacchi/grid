//! Runs the name's rules on a store's record.
//!
//! ```text
//! store reads       run                               store writes
//! Stored ---------> name::step(state, event, facts) -> Stored, result
//!                        | SignFailed?
//!                        +--> sign, then step again
//! ```
//!
//! The first step assumes signing fails. Any answer but `SignFailed` settles the
//! request without a certificate, so the rules alone say when one is signed.

use time::OffsetDateTime;
use uuid::Uuid;

use super::{History, Key, OptIn, Sign, name, token::Token};
use crate::store::{
    Held, Issued, Refusal, RenewAction, Renewal, Renewed, SeedRecord, Seeded, StoreError, renewal::RECORD_SKEW,
};

/// A name as a store keeps it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[expect(clippy::large_enum_variant, reason = "short-lived: one per request")]
pub(in crate::store) enum Stored {
    /// No record, and none deleted as far as the store read.
    Free,

    /// No record, deleted before.
    Deleted,

    /// A record.
    Record(Entry),
}

/// A name's record as a store keeps it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::store) struct Entry {
    /// The record renewal reads.
    pub(in crate::store) held: Held,

    /// Whether bootstrap issues the name.
    pub(in crate::store) reserved: bool,

    /// When the latest certificate issued for the name expires.
    pub(in crate::store) not_after: Option<OffsetDateTime>,
}

/// What a request did to a name.
#[derive(Debug)]
pub(in crate::store) struct Ran<T> {
    /// The name as the store must keep it, whatever the result.
    pub(in crate::store) after: Stored,

    /// What the caller is told.
    pub(in crate::store) result: Result<T, StoreError>,
}

/// Renew a certificate for `before`, signing only when the rules reach it.
pub(in crate::store) fn renew<F>(
    before: &Stored,
    renewal: &Renewal,
    (history, at): (History, OffsetDateTime),
    sign: F,
) -> Result<Ran<Renewed>, StoreError>
where
    F: FnOnce() -> Result<Issued, StoreError>,
{
    let mut keys = Keys::default();
    let name = keys.name(before);
    let key = keys.key(&renewal.requested_key);
    let step = |signed, not_after| {
        let event = name::Event::Renew(name::Request { key, not_after, at });
        name::step(&name, event, renew_facts(before, renewal, (history, signed))).ok_or_else(untaken)
    };

    let unsigned = step(Sign::Failed, None)?;
    let after = keys.stored(unsigned.state)?;
    if unsigned.reason != name::Reason::SignFailed {
        return Ok(Ran {
            after,
            result: Err(refused(unsigned.reason)),
        });
    }
    let issued = match sign() {
        Ok(issued) => issued,
        Err(error) => {
            return Ok(Ran {
                after,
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
    let Stored::Record(entry) = before else {
        return Err(untaken());
    };

    Ok(Ran {
        after: keys.stored(signed.state)?,
        result: Ok(Renewed {
            id: entry.held.id,
            action,
            replaced_key: entry.held.current_key.clone(),
            issued,
        }),
    })
}

/// Apply a seed to `before`.
pub(in crate::store) fn seed(
    before: &Stored,
    seed: &SeedRecord,
    at: OffsetDateTime,
) -> Result<(Stored, Seeded), StoreError> {
    let mut keys = Keys::default();
    let name = keys.name(before);
    let event = name::Event::Seed(name::Seeding {
        id: Uuid::new_v4(),
        key: keys.key(&seed.key_sha256),
        generation: seed.generation,
        issued_at: seed.issued_at,
        at,
    });
    let next = name::step(&name, event, seed_facts(before, seed)).ok_or_else(untaken)?;

    let seeded = match (next.reason, before) {
        (name::Reason::Registered, _) => Seeded::Registered,
        (name::Reason::Reset, Stored::Record(entry)) => Seeded::Reset {
            replaced_key: entry.held.current_key.clone(),
        },
        (name::Reason::Acknowledged, _) => Seeded::Acknowledged,
        (name::Reason::SeedUnchanged, _) => Seeded::Unchanged,
        (name::Reason::SeedOlder, _) => Seeded::Older,
        (name::Reason::NotReserved, _) => Seeded::NotReserved,
        _ => return Err(untaken()),
    };

    Ok((keys.stored(next.state)?, seeded))
}

/// The key texts one step sees; the rules get each text's place.
#[derive(Default)]
pub(super) struct Keys<'text>(Vec<&'text str>);

impl<'text> Keys<'text> {
    /// The rules' key for `text`; equal texts are one key.
    pub(super) fn key(&mut self, text: &'text str) -> Key {
        let place = self.0.iter().position(|&known| known == text).unwrap_or_else(|| {
            self.0.push(text);
            self.0.len().saturating_sub(1)
        });

        Key(place)
    }

    /// The rules' state for a stored name.
    pub(super) fn name(&mut self, stored: &'text Stored) -> name::Name {
        let entry = match stored {
            Stored::Free => return name::Name::Free,
            Stored::Deleted => return name::Name::Deleted,
            Stored::Record(entry) => entry,
        };
        let held = &entry.held;
        let record = name::Record {
            id: held.id,
            origin: if entry.reserved {
                name::Origin::Bootstrap
            } else {
                name::Origin::Invite
            },
            current: self.key(&held.current_key),
            previous: held.previous_key.as_deref().map(|text| self.key(text)),
            recorded_at: held.recorded_at,
            epoch_at: held.epoch_at,
            not_after: entry.not_after,
            generation: held.seed_generation,
        };

        if held.frozen {
            name::Name::Frozen(record)
        } else {
            name::Name::Held(record)
        }
    }

    /// The name a store keeps for the rules' state.
    pub(super) fn stored(&self, name: name::Name) -> Result<Stored, StoreError> {
        let (record, frozen) = match name {
            name::Name::Free => return Ok(Stored::Free),
            name::Name::Deleted => return Ok(Stored::Deleted),
            name::Name::Held(record) => (record, false),
            name::Name::Frozen(record) => (record, true),
        };

        Ok(Stored::Record(Entry {
            held: Held {
                id: record.id,
                current_key: self.text(record.current)?,
                previous_key: record.previous.map(|key| self.text(key)).transpose()?,
                recorded_at: record.recorded_at,
                epoch_at: record.epoch_at,
                frozen,
                seed_generation: record.generation,
            },
            reserved: record.origin == name::Origin::Bootstrap,
            not_after: record.not_after,
        }))
    }

    /// The text [`Self::key`] took.
    fn text(&self, key: Key) -> Result<String, StoreError> {
        self.0.get(key.0).map(|&text| text.to_owned()).ok_or_else(untaken)
    }
}

/// Facts for an event that reads none; an event sets those its rules read.
pub(super) fn name_facts() -> name::Facts {
    name::Facts {
        token: Token::Absent,
        opt_in: OptIn::Refuses,
        sign: Sign::Failed,
        history: History::New,
        connects_with: name::ConnectsWith::Stray,
        asks_for: name::AsksFor::Other,
        leaf: name::Leaf::Within,
        seed_age: name::SeedAge::Newer,
        seed_key: name::SeedKey::Unknown,
    }
}

/// The rules answered in a way the store has no result for: a bug, not a refusal.
pub(super) fn untaken() -> StoreError {
    StoreError::Backend("the lifecycle rules do not cover this request".to_owned())
}

/// What the renew rules read.
fn renew_facts(before: &Stored, renewal: &Renewal, (history, sign): (History, Sign)) -> name::Facts {
    let facts = name::Facts {
        sign,
        history,
        ..name_facts()
    };
    let Stored::Record(Entry { held, .. }) = before else {
        return facts;
    };
    let (presented, requested) = (&renewal.presented_key, &renewal.requested_key);

    let connects_with = if *presented == held.current_key {
        name::ConnectsWith::Current
    } else if held.previous_key.as_ref() == Some(presented) {
        name::ConnectsWith::Previous
    } else {
        name::ConnectsWith::Stray
    };
    let asks_for = if requested == presented {
        name::AsksFor::SameKey
    } else if *requested == held.current_key {
        name::AsksFor::Current
    } else if held.previous_key.as_ref() == Some(requested) {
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
        ..facts
    }
}

/// What the seed rules read.
fn seed_facts(before: &Stored, seed: &SeedRecord) -> name::Facts {
    let Stored::Record(Entry { held, .. }) = before else {
        return name_facts();
    };
    let known = held.current_key == seed.key_sha256 || held.previous_key.as_ref() == Some(&seed.key_sha256);

    name::Facts {
        seed_age: match held.seed_generation {
            Some(applied) if applied > seed.generation => name::SeedAge::Older,
            Some(applied) if applied == seed.generation => name::SeedAge::Same,
            _ => name::SeedAge::Newer,
        },
        seed_key: if known {
            name::SeedKey::Known
        } else {
            name::SeedKey::Unknown
        },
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
