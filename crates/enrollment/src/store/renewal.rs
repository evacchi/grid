//! Renewals and seeds of a site's enrollment record; `lifecycle` says which it admits.
//! The caller has already proven possession of an unexpired leaf for the name.

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Slack when comparing a leaf's `notBefore` with record times: the leaf's own backdate
/// plus the same again for clock skew between the signer and the database. Minutes, so
/// a stolen leaf cannot pass for one issued in another incarnation of the record.
pub const RECORD_SKEW: Duration = Duration::minutes(10);

/// An authenticated renewal request.
#[derive(Debug, Clone)]
pub struct Renewal {
    /// The site the presented leaf names.
    pub site_name: String,
    /// Key digest of the leaf presented over mTLS.
    pub presented_key: String,
    /// Key digest of the CSR, the key the new leaf certifies.
    pub requested_key: String,
    /// The presented leaf's `notBefore`.
    pub presented_not_before: OffsetDateTime,
}

/// A name's enrollment record, as renewal reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The enrollment record's identifier.
    pub id: Uuid,
    /// The key the latest issued leaf certifies.
    pub current_key: String,
    /// The key it replaced, kept so a renewal whose response was lost can retry.
    pub previous_key: Option<String>,
    /// When the record last changed.
    pub recorded_at: OffsetDateTime,
    /// When this incarnation of the record began: its insert, or a seed reset.
    pub epoch_at: OffsetDateTime,
    /// Renewal refused until a grid-admin deletes the record, after a fork.
    pub frozen: bool,
    /// The last bootstrap seed applied, for a reserved name.
    pub seed_generation: Option<u64>,
}

impl Held {
    /// A record written at `now`.
    #[must_use]
    pub fn new(id: Uuid, current_key: String, previous_key: Option<String>, now: OffsetDateTime) -> Self {
        Self {
            id,
            current_key,
            previous_key,
            recorded_at: now,
            epoch_at: now,
            frozen: false,
            seed_generation: None,
        }
    }
}

/// An admitted, signed renewal.
#[derive(Debug, Clone)]
pub struct Renewed {
    /// The enrollment record's identifier.
    pub id: Uuid,
    /// What the renewal did to the record.
    pub action: RenewAction,
    /// The key the record held as current before.
    pub replaced_key: String,
    /// The signed certificate.
    pub issued: super::Issued,
}

/// What an admitted renewal does to the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenewAction {
    /// The current key renews: the requested key becomes current.
    Rotate,
    /// A retry after a lost response: re-sign the current key, record unchanged.
    Resign,
}

/// Why a renewal was refused. Logged, never told to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// No record holds the name.
    #[error("no enrollment holds this site name")]
    UnknownSite,
    /// The CSR reuses a key the record already holds.
    #[error("the certificate request reuses a held key")]
    KeyReused,
    /// A valid leaf the record no longer holds asked for a key it does not hold: two
    /// holders of one identity. The record is frozen.
    #[error("a replaced key asked for a new key; the record is now frozen")]
    Forked,
    /// The record was frozen by an earlier fork.
    #[error("the record is frozen until a grid-admin deletes it")]
    Frozen,
    /// The leaf predates this incarnation of the record, which a recovery began.
    #[error("the presented certificate predates the site's current enrollment")]
    Superseded,
    /// The leaf is newer than the record, as after the database was restored.
    #[error("the presented certificate is newer than the site's record")]
    RecordBehind,
}

impl Refusal {
    /// Metric and log label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownSite => "unknown_site",
            Self::KeyReused => "key_reused",
            Self::Forked => "forked",
            Self::Frozen => "frozen",
            Self::Superseded => "superseded",
            Self::RecordBehind => "record_behind",
        }
    }
}

/// A reserved name's identity as bootstrap last vouched for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedRecord {
    /// The site.
    pub site_name: String,
    /// Key digest of the identity bootstrap issued.
    pub key_sha256: String,
    /// Increases with every identity bootstrap issues.
    pub generation: u64,
    /// The seeded leaf's `notBefore`, where the record's incarnation begins.
    pub issued_at: OffsetDateTime,
}

/// What applying a seed did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seeded {
    /// The reserved name had no record and now has one.
    Registered,
    /// A newer seed replaced the record's key, clearing any freeze.
    Reset {
        /// The key the record held.
        replaced_key: String,
    },
    /// A newer seed for a key the record already holds, current or previous: only its
    /// generation is recorded, so it never clears a freeze or rolls a renewal back.
    Acknowledged,
    /// The record already reflects this seed.
    Unchanged,
    /// The seed is older than the one the record applied: a rollback or a replay.
    Older,
    /// A record that is not reserved holds the name. Left alone.
    NotReserved,
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            Issued,
            lifecycle::{
                History, Key,
                name::{Name, Origin, Record},
                run,
            },
        },
        *,
    };

    /// What the rules answer a renewal for a key never enrolled, when signing succeeds.
    fn decide(held: Option<&Held>, renewal: &Renewal) -> Result<RenewAction, Refusal> {
        let issued = Issued {
            site_name: String::new(),
            certificate: String::new(),
            spiffe_id: String::new(),
            public_key_sha256: renewal.requested_key.clone(),
        };
        let before = stored(held.map(|held| (held, false)));
        let ran = run::renew(&before, renewal, (History::New, OffsetDateTime::now_utc()), || {
            Ok(issued)
        })
        .unwrap_or_else(|_| std::process::abort());

        match ran.result {
            Ok(renewed) => Ok(renewed.action),
            Err(crate::store::StoreError::Refused(refusal)) => Err(refusal),
            Err(_) => std::process::abort(),
        }
    }

    /// What the rules answer a seed.
    fn seed_decision(held: Option<(&Held, bool)>, seed: &SeedRecord) -> Seeded {
        run::seed(&stored(held), seed, OffsetDateTime::now_utc())
            .map_or_else(|_| std::process::abort(), |(_after, seeded)| seeded)
    }

    fn stored(held: Option<(&Held, bool)>) -> Name {
        let Some((held, reserved)) = held else {
            return Name::Free;
        };
        let key = |text: &str| Key::parse(text).unwrap_or_else(|_| std::process::abort());
        let record = Record {
            id: held.id,
            origin: if reserved { Origin::Bootstrap } else { Origin::Invite },
            current: key(&held.current_key),
            previous: held.previous_key.as_deref().map(key),
            recorded_at: held.recorded_at,
            epoch_at: held.epoch_at,
            not_after: None,
            generation: held.seed_generation,
        };

        if held.frozen {
            Name::Frozen(record)
        } else {
            Name::Held(record)
        }
    }

    /// A key digest that spells `label`.
    fn digest(label: &str) -> String {
        let hex: String = label.bytes().map(|byte| format!("{byte:02x}")).collect();
        format!("{hex:0<64}")
    }

    #[test]
    fn only_lowercase_hex_digests_are_keys() {
        let digest = digest("k1");
        assert_eq!(Key::parse(&digest).map(Key::hex).ok(), Some(digest.clone()), "a digest");

        let malformed = [
            String::new(),
            digest.to_uppercase().replace('0', "A"),
            format!("{digest}00"),
            digest.replacen("6b", "+b", 1),
            digest.replacen('6', "é", 1),
        ];
        for text in malformed {
            assert!(Key::parse(&text).is_err(), "{text:?} is not a digest");
        }
    }

    fn renewal(presented: &str, requested: &str) -> Renewal {
        issued_at(
            presented,
            requested,
            OffsetDateTime::now_utc().saturating_sub(Duration::minutes(5)),
        )
    }

    fn issued_at(presented: &str, requested: &str, not_before: OffsetDateTime) -> Renewal {
        Renewal {
            site_name: "site-a".to_owned(),
            presented_key: digest(presented),
            requested_key: digest(requested),
            presented_not_before: not_before,
        }
    }

    /// A stray valid leaf is a fork only inside this incarnation, within the skew, at both edges.
    #[test]
    fn a_stray_leaf_forks_only_within_the_record_incarnation() {
        let epoch = OffsetDateTime::now_utc().saturating_sub(Duration::days(10));
        let record = Held {
            epoch_at: epoch,
            recorded_at: epoch.saturating_add(Duration::days(1)),
            ..held("k1", Some("k0"))
        };
        let second = Duration::seconds(1);
        let floor = epoch.saturating_sub(RECORD_SKEW);
        let ceiling = record.recorded_at.saturating_add(RECORD_SKEW);
        let cases = [
            (
                "before the incarnation",
                floor.saturating_sub(second),
                Err(Refusal::Superseded),
            ),
            (
                "just inside the floor",
                floor.saturating_add(second),
                Err(Refusal::Forked),
            ),
            (
                "just inside the ceiling",
                ceiling.saturating_sub(second),
                Err(Refusal::Forked),
            ),
            (
                "after the record",
                ceiling.saturating_add(second),
                Err(Refusal::RecordBehind),
            ),
        ];
        for (name, not_before, expected) in cases {
            assert_eq!(
                decide(Some(&record), &issued_at("kx", "k9", not_before)),
                expected,
                "{name}"
            );
        }
        assert!(RECORD_SKEW <= Duration::minutes(10), "the window stays minutes wide");
    }

    fn held(current: &str, previous: Option<&str>) -> Held {
        Held::new(
            Uuid::nil(),
            digest(current),
            previous.map(digest),
            OffsetDateTime::now_utc(),
        )
    }

    /// A decision's name, record, renewal, and outcome.
    type Case<'held> = (&'static str, Option<&'held Held>, Renewal, Result<RenewAction, Refusal>);

    #[test]
    fn decisions() {
        let record = held("k1", Some("k0"));
        let frozen = Held {
            frozen: true,
            ..record.clone()
        };
        let cases: [Case<'_>; 9] = [
            (
                "the current key renews",
                Some(&record),
                renewal("k1", "k2"),
                Ok(RenewAction::Rotate),
            ),
            (
                "a lost response retries",
                Some(&record),
                renewal("k0", "k1"),
                Ok(RenewAction::Resign),
            ),
            (
                "the replaced key forks",
                Some(&record),
                renewal("k0", "k9"),
                Err(Refusal::Forked),
            ),
            (
                "an older valid key forks",
                Some(&record),
                renewal("kx", "k9"),
                Err(Refusal::Forked),
            ),
            (
                "the presented key again",
                Some(&record),
                renewal("k1", "k1"),
                Err(Refusal::KeyReused),
            ),
            (
                "the replaced key again",
                Some(&record),
                renewal("k1", "k0"),
                Err(Refusal::KeyReused),
            ),
            ("no record", None, renewal("k1", "k2"), Err(Refusal::UnknownSite)),
            (
                "a frozen record",
                Some(&frozen),
                renewal("k1", "k2"),
                Err(Refusal::Frozen),
            ),
            (
                "a frozen record retried",
                Some(&frozen),
                renewal("k0", "k1"),
                Err(Refusal::Frozen),
            ),
        ];
        for (name, held, renewal, expected) in cases {
            assert_eq!(decide(held, &renewal), expected, "{name}");
        }
    }

    #[test]
    fn seeds() {
        let seed = |generation| SeedRecord {
            site_name: "hub".to_owned(),
            key_sha256: digest("kb"),
            generation,
            issued_at: OffsetDateTime::now_utc(),
        };
        let applied = Held {
            seed_generation: Some(5),
            ..held("k1", None)
        };
        assert_eq!(seed_decision(None, &seed(1)), Seeded::Registered, "no record");
        assert_eq!(
            seed_decision(Some((&applied, true)), &seed(5)),
            Seeded::Unchanged,
            "same seed"
        );
        assert_eq!(
            seed_decision(Some((&applied, true)), &seed(4)),
            Seeded::Older,
            "older seed"
        );
        assert_eq!(
            seed_decision(Some((&applied, true)), &seed(6)),
            Seeded::Reset {
                replaced_key: digest("k1")
            },
            "newer seed"
        );
        let holding = Held {
            seed_generation: Some(5),
            frozen: true,
            ..held("kb", None)
        };
        assert_eq!(
            seed_decision(Some((&holding, true)), &seed(9)),
            Seeded::Acknowledged,
            "re-seeding the held key leaves a freeze in place"
        );
        let renewed_away = Held {
            seed_generation: Some(5),
            ..held("k2", Some("kb"))
        };
        assert_eq!(
            seed_decision(Some((&renewed_away, true)), &seed(9)),
            Seeded::Acknowledged,
            "a seed read before the hub renewed does not roll it back"
        );
        assert_eq!(
            seed_decision(Some((&applied, false)), &seed(9)),
            Seeded::NotReserved,
            "a spoke's record"
        );
    }
}
