//! Runs every rule on the memory store's state, under the lock its caller holds.

use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    History, OptIn, Sign, name,
    run::{self, Entry, Keys, Stored, untaken},
    token,
};
use crate::store::{Inner, Issued, NewSiteToken, Pin, Renewal, Renewed, SeedRecord, Seeded, StoreError, TokenRow};

impl Inner {
    /// Mint a token.
    pub(in crate::store) fn mint(&mut self, new: NewSiteToken, now: OffsetDateTime) -> Result<Uuid, StoreError> {
        let token_id = new.token_id.unwrap_or_else(Uuid::new_v4);
        let row = self.tokens.get(&token_id);
        let outstanding = self
            .tokens
            .values()
            .any(|other| other.site_name == new.site_name && state(Some(other), now) == token::Token::Live);
        let facts = token::Facts {
            name: Keys::default().name(&self.stored(&new.site_name)),
            opt_in: opt_in(new.allow_deleted_name),
            pin: if outstanding {
                token::Pin::Outstanding
            } else {
                token::Pin::Clear
            },
            digest: if self.by_digest.contains_key(&new.token_sha256) {
                token::Digest::InUse
            } else {
                token::Digest::Unused
            },
            expiry: if new.expires_at > now {
                token::Expiry::Ahead
            } else {
                token::Expiry::Behind
            },
            retry: if row.is_some_and(|row| repeats(row, &new)) {
                token::Retry::Same
            } else {
                token::Retry::Changed
            },
            sign: Sign::Failed,
            history: History::New,
        };

        let next = token::step(&state(row, now), token::Event::Mint, facts).ok_or_else(untaken)?;
        if next.reason == token::Reason::Minted {
            self.insert(token_id, new);
            return Ok(token_id);
        }
        if next.reason != token::Reason::Retried {
            return Err(refused(next.reason));
        }
        Ok(token_id)
    }

    /// Redeem a token: step it and the name it pins together.
    pub(in crate::store) fn redeem<F>(
        &mut self,
        token_sha256: &str,
        now: OffsetDateTime,
        sign: F,
    ) -> Result<(Uuid, Issued), StoreError>
    where
        F: FnOnce(&Pin) -> Result<Issued, StoreError>,
    {
        let token_id = self.by_digest.get(token_sha256).copied().unwrap_or_default();
        let row = self.tokens.get(&token_id);
        let token = state(row, now);
        let opt_in = opt_in(row.is_some_and(|row| row.allow_deleted_name));
        let pin = row.map(|row| Pin {
            site_name: row.site_name.clone(),
            public_key_sha256: row.public_key_sha256.clone(),
        });
        let before = pin.as_ref().map_or(Stored::Free, |pin| self.stored(&pin.site_name));

        let mut keys = Keys::default();
        let name = keys.name(&before);
        let id = Uuid::new_v4();
        let step = |signed, history| {
            let facts = token::Facts {
                name,
                opt_in,
                pin: token::Pin::Clear,
                digest: token::Digest::Unused,
                expiry: token::Expiry::Ahead,
                retry: token::Retry::Changed,
                sign: signed,
                history,
            };
            token::step(&token, token::Event::Redeem(id), facts).ok_or_else(untaken)
        };

        // As in `run`: any answer but `SignFailed` needs no certificate.
        let unsigned = step(Sign::Failed, History::New)?;
        if unsigned.reason != token::Reason::SignFailed {
            return Err(refused(unsigned.reason));
        }
        let pin = pin.ok_or_else(untaken)?;
        let issued = sign(&pin)?;

        let history = self.history(&issued.public_key_sha256);
        let next_token = step(Sign::Signed, history)?;
        let event = name::Event::Redeem(name::Enrollment {
            id,
            key: keys.key(&issued.public_key_sha256),
            not_after: issued.not_after(),
            at: now,
        });
        let facts = name::Facts {
            token,
            opt_in,
            sign: Sign::Signed,
            history,
            ..run::name_facts()
        };
        let next_name = name::step(&name, event, facts).ok_or_else(untaken)?;

        self.put(&pin.site_name, keys.stored(next_name.state)?);
        self.keep(token_id, next_token.state);
        if next_token.reason != token::Reason::Redeemed {
            return Err(refused(next_token.reason));
        }
        Ok((id, issued))
    }

    /// Revoke a token.
    pub(in crate::store) fn revoke(&mut self, token_id: Uuid, now: OffsetDateTime) -> Result<(), StoreError> {
        let facts = token::Facts {
            name: name::Name::Free,
            opt_in: OptIn::Refuses,
            pin: token::Pin::Clear,
            digest: token::Digest::Unused,
            expiry: token::Expiry::Ahead,
            retry: token::Retry::Changed,
            sign: Sign::Failed,
            history: History::New,
        };
        let token = state(self.tokens.get(&token_id), now);
        let next = token::step(&token, token::Event::Revoke, facts).ok_or_else(untaken)?;

        self.keep(token_id, next.state);
        if next.reason != token::Reason::Revoked {
            return Err(refused(next.reason));
        }
        Ok(())
    }

    /// Renew a name's certificate.
    pub(in crate::store) fn renew<F>(
        &mut self,
        renewal: &Renewal,
        now: OffsetDateTime,
        sign: F,
    ) -> Result<Renewed, StoreError>
    where
        F: FnOnce() -> Result<Issued, StoreError>,
    {
        let before = self.stored(&renewal.site_name);
        let history = self.history(&renewal.requested_key);
        let ran = run::renew(&before, renewal, (history, now), sign)?;

        self.put(&renewal.site_name, ran.after);
        ran.result
    }

    /// Apply a seed to a name.
    pub(in crate::store) fn seed(&mut self, seed: &SeedRecord, now: OffsetDateTime) -> Result<Seeded, StoreError> {
        let (after, seeded) = run::seed(&self.stored(&seed.site_name), seed, now)?;

        self.put(&seed.site_name, after);
        Ok(seeded)
    }

    /// Delete a name's record.
    pub(in crate::store) fn delete(&mut self, site_name: &str) -> Result<(), StoreError> {
        let before = self.stored(site_name);
        let mut keys = Keys::default();
        let next = name::step(&keys.name(&before), name::Event::Delete, run::name_facts()).ok_or_else(untaken)?;

        self.put(site_name, keys.stored(next.state)?);
        if next.reason != name::Reason::Removed {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Read a name.
    fn stored(&self, site_name: &str) -> Stored {
        if let Some((held, reserved)) = self.issued_names.get(site_name) {
            return Stored::Record(Entry {
                held: held.clone(),
                reserved: *reserved,
                not_after: self.not_after.get(site_name).copied(),
            });
        }
        if self.deleted_names.contains(site_name) {
            return Stored::Deleted;
        }

        Stored::Free
    }

    /// Write a name, and its current key to the enrolled history.
    fn put(&mut self, site_name: &str, name: Stored) {
        self.issued_names.remove(site_name);
        self.not_after.remove(site_name);
        let entry = match name {
            Stored::Free => return,
            Stored::Deleted => return self.deleted_names.extend([site_name.to_owned()]),
            Stored::Record(entry) => entry,
        };

        self.enrolled_keys.insert(entry.held.current_key.clone());
        self.not_after
            .extend(entry.not_after.map(|until| (site_name.to_owned(), until)));
        self.issued_names
            .insert(site_name.to_owned(), (entry.held, entry.reserved));
    }

    /// Write what a step changes in a held token: its removal or its spender.
    fn keep(&mut self, token_id: Uuid, token: token::Token) {
        match token {
            token::Token::Absent => self.forget(token_id),
            token::Token::Live | token::Token::Expired => {},
            token::Token::Spent(by) => {
                if let Some(row) = self.tokens.get_mut(&token_id) {
                    row.redeemed_by = Some(by);
                }
            },
        }
    }

    /// Drop a token, as revoke does.
    fn forget(&mut self, token_id: Uuid) {
        if let Some(row) = self.tokens.remove(&token_id) {
            self.by_digest.remove(&row.token_sha256);
        }
    }

    /// Write a new token.
    fn insert(&mut self, token_id: Uuid, new: NewSiteToken) {
        self.by_digest.insert(new.token_sha256.clone(), token_id);
        self.tokens.insert(
            token_id,
            TokenRow {
                token_sha256: new.token_sha256,
                site_name: new.site_name,
                grid_network_ref: new.grid_network_ref,
                issued_by: new.issued_by,
                public_key_sha256: new.public_key_sha256,
                expires_at: new.expires_at,
                allow_deleted_name: new.allow_deleted_name,
                redeemed_by: None,
            },
        );
    }

    /// Whether a key was enrolled before.
    fn history(&self, key_sha256: &str) -> History {
        if self.enrolled_keys.contains(key_sha256) {
            History::Enrolled
        } else {
            History::New
        }
    }
}

/// The rules' state for a token row.
fn state(row: Option<&TokenRow>, now: OffsetDateTime) -> token::Token {
    let Some(row) = row else {
        return token::Token::Absent;
    };
    if let Some(by) = row.redeemed_by {
        return token::Token::Spent(by);
    }

    if row.expires_at > now {
        token::Token::Live
    } else {
        token::Token::Expired
    }
}

/// Whether a mint repeats the token `row` holds.
fn repeats(row: &TokenRow, new: &NewSiteToken) -> bool {
    row.token_sha256 == new.token_sha256
        && row.site_name == new.site_name
        && row.grid_network_ref == new.grid_network_ref
        && row.issued_by == new.issued_by
        && row.public_key_sha256 == new.public_key_sha256
        && row.expires_at == new.expires_at
        && row.allow_deleted_name == new.allow_deleted_name
}

/// The rules' reading of `allow_deleted_name`.
fn opt_in(allow_deleted_name: bool) -> OptIn {
    if allow_deleted_name {
        OptIn::Allows
    } else {
        OptIn::Refuses
    }
}

/// The error a refused token request returns.
fn refused(reason: token::Reason) -> StoreError {
    match reason {
        token::Reason::NameTaken => StoreError::NameTaken,
        token::Reason::NameDeleted => StoreError::NameDeleted,
        token::Reason::TokenOutstanding => StoreError::TokenOutstanding,
        token::Reason::TokenInvalid => StoreError::TokenInvalid,
        token::Reason::KeyReused => StoreError::KeyReused,
        token::Reason::NotFound => StoreError::NotFound,
        token::Reason::DigestInUse | token::Reason::IdInUse => StoreError::Backend(reason.message().to_owned()),
        token::Reason::Minted
        | token::Reason::Retried
        | token::Reason::Redeemed
        | token::Reason::Revoked
        | token::Reason::Lapsed
        | token::Reason::SignFailed => untaken(),
    }
}
