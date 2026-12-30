//! Both stores against the lifecycle rules.
//!
//! A case puts a store in one of the spec's states, runs one operation, and requires the
//! step to name the state and result the store ends with. The same cases run on the memory
//! store and, when `ENROLLMENT_TEST_DATABASE_URL` is set, on Postgres in a schema of its own.

#![expect(clippy::expect_used, reason = "tests")]

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{History, Key, OptIn, Sign, name, token};
use crate::store::{
    Inner, Issued, MemoryStore, NewSiteToken, Store, StoreError, TokenRow,
    renewal::{RECORD_SKEW, Refusal, RenewAction, Renewal, SeedRecord, Seeded},
};

#[tokio::test]
async fn the_memory_store_follows_the_rules() {
    follows(&Backend::Memory).await;
}

#[tokio::test]
async fn the_postgres_store_follows_the_rules() {
    let Ok(url) = std::env::var("ENROLLMENT_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("ENROLLMENT_REQUIRE_TEST_DATABASE").is_none(),
            "ENROLLMENT_REQUIRE_TEST_DATABASE is set but ENROLLMENT_TEST_DATABASE_URL is not"
        );
        return;
    };
    let schema = format!("lifecycle_{}", Uuid::new_v4().simple());
    let admin = PgPool::connect(&url).await.expect("connect to the test database");
    run(&admin, &format!("CREATE SCHEMA {schema}")).await;

    let separator = if url.contains('?') { '&' } else { '?' };
    let scoped = format!("{url}{separator}options=-c%20search_path%3D{schema}");
    let backend = Backend::Postgres(
        Store::postgres(&scoped).await.expect("apply the schema"),
        PgPool::connect(&scoped).await.expect("connect to the schema"),
    );
    follows(&backend).await;

    run(&admin, &format!("DROP SCHEMA {schema} CASCADE")).await;
}

#[test]
fn the_rules_tabulate() {
    assert!(!name::table().is_empty(), "the name step has rules");
    assert!(!token::table().is_empty(), "the token step has rules");
    assert!(name::MERMAID.contains("Held --> Frozen"), "a fork freezes");
    assert!(token::MERMAID.contains("Live --> Spent"), "a redeem spends");
}

// ---------------------------------------------------------------------------
// Test Utilities
// ---------------------------------------------------------------------------

/// Every operation, over every state and fact it reads.
async fn follows(backend: &Backend) {
    assert_eq!(mints(backend).await, 512, "every mint ran");
    assert_eq!(redeems(backend).await, 128, "every redeem ran");
    assert_eq!(removals(backend).await, 16, "every revoke, expiry and delete ran");
    assert_eq!(renewals(backend).await, 1920, "every renewal ran");
    assert_eq!(seeds(backend).await, 146, "every seed ran");
}

/// Mints, by token and name state and every fact a mint reads.
async fn mints(backend: &Backend) -> u32 {
    let mut cases = 0_u32;
    for world in worlds() {
        for pin in [token::Pin::Outstanding, token::Pin::Clear] {
            for digest in [token::Digest::InUse, token::Digest::Unused] {
                for expiry in [token::Expiry::Ahead, token::Expiry::Behind] {
                    for retry in [token::Retry::Same, token::Retry::Changed] {
                        let case = Case::new(backend, world).await;
                        if pin == token::Pin::Outstanding {
                            case.hold("rival", &case.site).await;
                        }
                        if digest == token::Digest::InUse && world.token == token::Token::Absent {
                            case.hold("digest", &case.text("elsewhere")).await;
                        }

                        let mut new = case.token_named("digest", &case.site);
                        new.token_id = Some(case.token_id);
                        let lapsed = match world.token {
                            token::Token::Absent => expiry == token::Expiry::Behind,
                            token::Token::Expired => true,
                            token::Token::Live | token::Token::Spent(_) => false,
                        };
                        if lapsed {
                            new.expires_at = case.lapsed();
                        }
                        if retry == token::Retry::Changed {
                            "another operator".clone_into(&mut new.issued_by);
                        }
                        let wanted = match case.store.mint_site_token(new).await {
                            Ok(_) if world.token == token::Token::Absent => token::Reason::Minted,
                            Ok(_) => token::Reason::Retried,
                            Err(error) => refusal(&error),
                        };

                        let facts = token::Facts {
                            pin,
                            digest,
                            expiry,
                            retry,
                            ..token_facts(&case, world)
                        };
                        let text = format!("mint {world:?}, {facts:?}");
                        assert_eq!(
                            token::step(&world.token, token::Event::Mint, facts).map(|next| (next.state, next.reason)),
                            Some((case.token().await, wanted)),
                            "{text}"
                        );
                        assert_eq!(case.name().await, case.before, "a mint leaves the name: {text}");
                        cases = cases.saturating_add(1);
                    }
                }
            }
        }
    }
    cases
}

/// Redeems, stepping both machines, by token and name state and every fact a redeem reads.
async fn redeems(backend: &Backend) -> u32 {
    let (certificate, not_after) = leaf();
    let mut cases = 0_u32;
    for world in worlds() {
        for sign in SIGNS {
            for history in [History::New, History::Enrolled] {
                let case = Case::new(backend, world).await;
                if history == History::Enrolled {
                    case.enroll(OTHER).await;
                }

                let signed = signing(sign, &case.digest(OTHER), &certificate);
                let result = case
                    .store
                    .redeem_and_issue(&case.text("digest"), move |_pin| signed)
                    .await;
                let (id, wanted) = match result {
                    Ok((id, _)) => (id, token::Reason::Redeemed),
                    Err(error) => (Uuid::nil(), refusal(&error)),
                };
                let after = case.name().await;

                let token_facts = token::Facts {
                    sign,
                    history,
                    ..token_facts(&case, world)
                };
                let name_facts = name::Facts {
                    token: world.token,
                    opt_in: world.opt_in,
                    sign,
                    history,
                    ..name_facts()
                };
                let enrollment = name::Enrollment {
                    id,
                    key: key(OTHER),
                    not_after,
                    at: clock(&after),
                };
                let text = format!("redeem {world:?}, {sign:?}, {history:?}");
                assert_eq!(
                    token::step(&world.token, token::Event::Redeem(id), token_facts)
                        .map(|next| (next.state, next.reason)),
                    Some((case.token().await, wanted)),
                    "token: {text}"
                );
                assert_eq!(
                    name::step(&case.before, name::Event::Redeem(enrollment), name_facts)
                        .map(|next| (next.state, next.reason.code())),
                    Some((after, wanted.code())),
                    "name: {text}"
                );
                assert_eq!(
                    case.is_enrolled(OTHER).await,
                    history == History::Enrolled || wanted == token::Reason::Redeemed,
                    "only a redeem enrolls the key: {text}"
                );
                cases = cases.saturating_add(1);
            }
        }
    }
    cases
}

/// Revokes, expiries and deletes, by token and name state.
async fn removals(backend: &Backend) -> u32 {
    let mut cases = 0_u32;
    for world in worlds().into_iter().filter(|world| world.opt_in == OptIn::Refuses) {
        let revoked = Case::new(backend, world).await;
        let wanted = revoked
            .store
            .revoke_site_token(revoked.token_id)
            .await
            .map_or_else(|error| refusal(&error), |()| token::Reason::Revoked);
        let facts = token_facts(&revoked, world);
        assert_eq!(
            token::step(&world.token, token::Event::Revoke, facts).map(|next| (next.state, next.reason)),
            Some((revoked.token().await, wanted)),
            "revoke {world:?}"
        );
        assert_eq!(
            revoked.name().await,
            revoked.before,
            "a revoke leaves the name: {world:?}"
        );

        let aged = Case::new(backend, world).await;
        aged.age().await;
        let expired = token::step(&world.token, token::Event::Expire, token_facts(&aged, world)).map(|next| next.state);
        assert_eq!(expired.unwrap_or(world.token), aged.token().await, "expire {world:?}");
        assert_eq!(
            expired.is_some(),
            world.token == token::Token::Live,
            "only a live token expires"
        );

        let deleted = Case::new(backend, world).await;
        let outcome = deleted
            .store
            .delete_enrollment(&deleted.site)
            .await
            .map_or(name::Reason::NotFound, |()| name::Reason::Removed);
        assert_eq!(
            name::step(&deleted.before, name::Event::Delete, name_facts()).map(|next| (next.state, next.reason)),
            Some((deleted.name().await, outcome)),
            "delete {world:?}"
        );
        assert_eq!(
            deleted.token().await,
            world.token,
            "a delete leaves the token: {world:?}"
        );
        cases = cases.saturating_add(1);
    }
    cases
}

/// Renewals of a held and a frozen record, by the keys, the leaf's age, what `sign` returns and the history.
async fn renewals(backend: &Backend) -> u32 {
    let (readable, until) = leaf();
    let recorded_at = epoch().saturating_add(Duration::days(1));
    let second = Duration::seconds(1);
    let floor = epoch().saturating_sub(RECORD_SKEW);
    let ceiling = recorded_at.saturating_add(RECORD_SKEW);
    let leaves = [
        floor.saturating_sub(second),
        floor,
        epoch(),
        ceiling,
        ceiling.saturating_add(second),
    ];

    let signers = [
        (Sign::Signed, readable.as_str(), until),
        (Sign::Signed, UNREADABLE, None),
        (Sign::Failed, "", None),
    ];

    let mut cases = 0_u32;
    for (presented, requested) in pairs() {
        for (previous, frozen) in [(true, true), (true, false), (false, true), (false, false)] {
            for ((sign, certificate, not_after), enrolled) in
                signers.into_iter().flat_map(|signer| [(signer, true), (signer, false)])
            {
                for presented_not_before in leaves {
                    let record = name::Record {
                        previous: previous.then(|| key(PREVIOUS)),
                        recorded_at,
                        not_after: Some(epoch()),
                        ..record()
                    };
                    let case = Case::new(backend, World::of(record, frozen)).await;
                    if enrolled {
                        for label in KEYS {
                            case.enroll(label).await;
                        }
                    }

                    let renewal = Renewal {
                        site_name: case.site.clone(),
                        presented_key: case.digest(presented),
                        requested_key: case.digest(requested),
                        presented_not_before,
                    };
                    let signed = signing(sign, &case.digest(requested), certificate);
                    let wanted = renewed(case.store.renew_and_issue(&renewal, move || signed).await);
                    let after = case.name().await;

                    let request = name::Request {
                        key: key(requested),
                        not_after,
                        at: clock(&after),
                    };
                    let facts = name::Facts {
                        sign,
                        history: if enrolled || requested == CURRENT {
                            History::Enrolled
                        } else {
                            History::New
                        },
                        ..renew_facts(&record, (key(presented), key(requested)), presented_not_before)
                    };
                    assert_eq!(
                        name::step(&case.before, name::Event::Renew(request), facts)
                            .map(|next| (next.state, next.reason)),
                        Some((after, wanted)),
                        "renew presented {presented}, requested {requested}, previous {previous}, frozen {frozen}, \
                         {facts:?}"
                    );
                    cases = cases.saturating_add(1);
                }
            }
        }
    }
    cases
}

/// Seeds of every record a name can hold, and of a name with none.
async fn seeds(backend: &Backend) -> u32 {
    let mut cases = 0_u32;
    for name in [name::Name::Free, name::Name::Deleted] {
        seeded(
            backend,
            World {
                name,
                ..World::of(record(), false)
            },
            (OTHER, 1),
        )
        .await;
        cases = cases.saturating_add(1);
    }

    for origin in [name::Origin::Invite, name::Origin::Bootstrap] {
        for applied in [None, Some(5)] {
            for generation in [4, 5, 6] {
                for label in [CURRENT, PREVIOUS, OTHER] {
                    for (previous, frozen) in [(true, true), (true, false), (false, true), (false, false)] {
                        let record = name::Record {
                            origin,
                            previous: previous.then(|| key(PREVIOUS)),
                            not_after: Some(epoch()),
                            generation: applied,
                            ..record()
                        };
                        seeded(backend, World::of(record, frozen), (label, generation)).await;
                        cases = cases.saturating_add(1);
                    }
                }
            }
        }
    }
    cases
}

/// One seed, for the key `label` and a generation.
async fn seeded(backend: &Backend, world: World, (label, generation): (&'static str, u64)) {
    let case = Case::new(backend, world).await;
    let seed = SeedRecord {
        site_name: case.site.clone(),
        key_sha256: case.digest(label),
        generation,
        issued_at: epoch().saturating_add(Duration::days(7)),
    };
    let wanted = match case.store.seed_reserved(&seed).await.expect("seed") {
        Seeded::Registered => name::Reason::Registered,
        Seeded::Reset { .. } => name::Reason::Reset,
        Seeded::Acknowledged => name::Reason::Acknowledged,
        Seeded::Unchanged => name::Reason::SeedUnchanged,
        Seeded::Older => name::Reason::SeedOlder,
        Seeded::NotReserved => name::Reason::NotReserved,
    };
    let after = case.name().await;

    let facts = match case.before {
        name::Name::Held(record) | name::Name::Frozen(record) => seed_facts(&record, key(label), generation),
        name::Name::Free | name::Name::Deleted => name_facts(),
    };
    let event = name::Event::Seed(name::Seeding {
        id: held(&after).map_or(Uuid::nil(), |record| record.id),
        key: key(label),
        generation,
        issued_at: seed.issued_at,
        at: clock(&after),
    });
    assert_eq!(
        name::step(&case.before, event, facts).map(|next| (next.state, next.reason)),
        Some((after, wanted)),
        "seed {label} at {generation} on {world:?}"
    );
}

/// The store a case runs on.
enum Backend {
    /// A fresh memory store per case.
    Memory,

    /// One database, with names, keys and tokens of its own per case.
    Postgres(Store, PgPool),
}

/// The states a case starts from.
#[derive(Clone, Copy, Debug)]
struct World {
    /// The token's state.
    token: token::Token,

    /// The pinned name's state; a case gives its record a fresh identifier.
    name: name::Name,

    /// Whether the token may enroll a deleted name.
    opt_in: OptIn,
}

impl World {
    /// A name holding `record`, and no token.
    fn of(record: name::Record, frozen: bool) -> Self {
        Self {
            token: token::Token::Absent,
            name: if frozen {
                name::Name::Frozen(record)
            } else {
                name::Name::Held(record)
            },
            opt_in: OptIn::Refuses,
        }
    }
}

/// Every token state, name state and token policy.
fn worlds() -> Vec<World> {
    let tokens = [
        token::Token::Absent,
        token::Token::Live,
        token::Token::Expired,
        token::Token::Spent(Uuid::from_u128(2)),
    ];
    let names = [
        name::Name::Free,
        name::Name::Deleted,
        name::Name::Held(record()),
        name::Name::Frozen(record()),
    ];

    tokens
        .into_iter()
        .flat_map(|token| names.map(|name| (token, name)))
        .flat_map(|(token, name)| [OptIn::Allows, OptIn::Refuses].map(|opt_in| World { token, name, opt_in }))
        .collect()
}

/// One store, put in a [`World`], with names, keys and digests no other case uses.
struct Case {
    /// The store under test.
    store: Store,

    /// The database behind it, when it has one.
    pool: Option<PgPool>,

    /// Prefix of everything this case names.
    prefix: String,

    /// The site name.
    site: String,

    /// The token's identifier.
    token_id: Uuid,

    /// When an unexpired token of this case expires.
    expires_at: OffsetDateTime,

    /// Whether this case's tokens may enroll a deleted name.
    opt_in: OptIn,

    /// The name's state before the operation.
    before: name::Name,
}

impl Case {
    /// Put a store in `world`.
    async fn new(backend: &Backend, world: World) -> Self {
        let (store, pool) = match backend {
            Backend::Memory => (Store::memory(), None),
            Backend::Postgres(Store::Postgres(store), pool) => (Store::Postgres(store.clone()), Some(pool.clone())),
            Backend::Postgres(Store::Memory(_), _) => std::process::abort(),
        };
        let fresh = |record| name::Record {
            id: Uuid::new_v4(),
            ..record
        };
        let prefix = Uuid::new_v4().simple().to_string();
        let case = Self {
            store,
            pool,
            site: format!("{prefix}-site"),
            prefix,
            token_id: Uuid::new_v4(),
            expires_at: now().saturating_add(Duration::HOUR),
            opt_in: world.opt_in,
            before: match world.name {
                name::Name::Held(record) => name::Name::Held(fresh(record)),
                name::Name::Frozen(record) => name::Name::Frozen(fresh(record)),
                name @ (name::Name::Free | name::Name::Deleted) => name,
            },
        };

        case.put_name().await;
        let row = case.token_named("digest", &case.site);
        let live = (case.token_id, row.expires_at, None);
        match world.token {
            token::Token::Absent => {},
            token::Token::Live => case.put_token(&row, live).await,
            token::Token::Expired => case.put_token(&row, (case.token_id, case.lapsed(), None)).await,
            token::Token::Spent(by) => case.put_token(&row, (case.token_id, row.expires_at, Some(by))).await,
        }
        case
    }

    /// `label` as this case spells it in the store.
    fn text(&self, label: &str) -> String {
        format!("{}-{label}", self.prefix)
    }

    /// The digest this case stores for the key `label`.
    fn digest(&self, label: &str) -> String {
        format!("{}{:0>32}", self.prefix, position(label))
    }

    /// An expiry of this case that has passed.
    fn lapsed(&self) -> OffsetDateTime {
        self.expires_at.saturating_sub(Duration::HOUR.saturating_mul(2))
    }

    /// This case's token fields, for the digest `label` and a site.
    fn token_named(&self, label: &str, site_name: &str) -> NewSiteToken {
        NewSiteToken {
            token_id: None,
            token_sha256: self.text(label),
            public_key_sha256: None,
            site_name: site_name.to_owned(),
            grid_network_ref: "grid".to_owned(),
            issued_by: "operator".to_owned(),
            expires_at: self.expires_at,
            allow_deleted_name: self.opt_in == OptIn::Allows,
        }
    }

    /// Store another live token.
    async fn hold(&self, label: &str, site_name: &str) {
        let row = self.token_named(label, site_name);
        self.put_token(&row, (Uuid::new_v4(), row.expires_at, None)).await;
    }

    /// Store a token row with its identifier, expiry and spender.
    async fn put_token(&self, row: &NewSiteToken, (id, expires_at, by): (Uuid, OffsetDateTime, Option<Uuid>)) {
        let Some(pool) = &self.pool else {
            self.edit(|inner| {
                inner.by_digest.insert(row.token_sha256.clone(), id);
                inner.tokens.insert(
                    id,
                    TokenRow {
                        token: NewSiteToken {
                            token_id: Some(id),
                            expires_at,
                            ..row.clone()
                        },
                        redeemed_by: by,
                    },
                );
            });
            return;
        };

        sqlx::query(
            "INSERT INTO site_tokens
                 (id, token_sha256, site_name, grid_network_ref, issued_by, expires_at, allow_deleted_name,
                  redeemed_by, redeemed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $8 IS NULL THEN NULL ELSE NOW() END)",
        )
        .bind(id)
        .bind(&row.token_sha256)
        .bind(&row.site_name)
        .bind(&row.grid_network_ref)
        .bind(&row.issued_by)
        .bind(expires_at)
        .bind(row.allow_deleted_name)
        .bind(by)
        .execute(pool)
        .await
        .expect("store a token");
    }

    /// Store the name's state before the operation.
    async fn put_name(&self) {
        let record = match self.before {
            name::Name::Free => return,
            name::Name::Deleted => return self.put_deleted().await,
            name::Name::Held(record) | name::Name::Frozen(record) => record,
        };
        let frozen = matches!(self.before, name::Name::Frozen(_));
        let current = self.digest(label(record.current));
        let previous = record.previous.map(|previous| self.digest(label(previous)));
        let reserved = record.origin == name::Origin::Bootstrap;
        self.enroll(label(record.current)).await;

        let Some(pool) = &self.pool else {
            let parse = |text: &str| Key::parse(text).expect("a digest");
            let stored = name::Record {
                current: parse(&current),
                previous: previous.as_deref().map(parse),
                ..record
            };
            let name = if frozen {
                name::Name::Frozen(stored)
            } else {
                name::Name::Held(stored)
            };
            self.edit(|inner| inner.names.extend([(self.site.clone(), name)]));
            return;
        };

        sqlx::query(
            "INSERT INTO site_enrollments
                 (id, site_token_id, site_name, public_key_sha256, spiffe_id, previous_public_key_sha256, renewed_at,
                  frozen_at, reserved, seed_generation, epoch_at, not_after)
             VALUES ($1, $1, $2, $3, '', $4, $5, CASE WHEN $6 THEN NOW() END, $7, $8, $9, $10)",
        )
        .bind(record.id)
        .bind(&self.site)
        .bind(current)
        .bind(previous)
        .bind(record.recorded_at)
        .bind(frozen)
        .bind(reserved)
        .bind(record.generation.and_then(|generation| i64::try_from(generation).ok()))
        .bind(record.epoch_at)
        .bind(record.not_after)
        .execute(pool)
        .await
        .expect("store a record");
    }

    /// Record the name as deleted.
    async fn put_deleted(&self) {
        let Some(pool) = &self.pool else {
            return self.edit(|inner| inner.names.extend([(self.site.clone(), name::Name::Deleted)]));
        };

        sqlx::query("INSERT INTO deleted_site_names (site_name) VALUES ($1)")
            .bind(&self.site)
            .execute(pool)
            .await
            .expect("store a deleted name");
    }

    /// Add a key to the enrolled history.
    async fn enroll(&self, label: &str) {
        let Some(pool) = &self.pool else {
            return self.edit(|inner| inner.enrolled_keys.extend(Key::parse(&self.digest(label))));
        };

        sqlx::query("INSERT INTO enrolled_keys (public_key_sha256, site_name) VALUES ($1, '') ON CONFLICT DO NOTHING")
            .bind(self.digest(label))
            .execute(pool)
            .await
            .expect("store a key");
    }

    /// Let this case's tokens expire: move the memory store's clock, or the rows' expiry.
    async fn age(&self) {
        let Some(pool) = &self.pool else {
            return self.memory().advance(Duration::HOUR.saturating_mul(2));
        };

        sqlx::query("UPDATE site_tokens SET expires_at = $2 WHERE id = $1")
            .bind(self.token_id)
            .bind(self.lapsed())
            .execute(pool)
            .await
            .expect("age a token");
    }

    /// The token's state now.
    async fn token(&self) -> token::Token {
        match self.store.redeemed_enrollment(self.token_id).await {
            Err(StoreError::NotFound) => return token::Token::Absent,
            Ok(Some(by)) => return token::Token::Spent(by),
            Ok(None) => {},
            Err(_) => std::process::abort(),
        }
        if self
            .store
            .token_valid(&self.text("digest"))
            .await
            .expect("read a token")
        {
            return token::Token::Live;
        }

        token::Token::Expired
    }

    /// The name's state now.
    async fn name(&self) -> name::Name {
        let Some(found) = self.store.enrollment(&self.site).await.expect("read a record") else {
            return if self.is_deleted().await {
                name::Name::Deleted
            } else {
                name::Name::Free
            };
        };
        let record = name::Record {
            id: found.held.id,
            origin: if found.reserved {
                name::Origin::Bootstrap
            } else {
                name::Origin::Invite
            },
            current: self.key_of(&found.held.current_key),
            previous: found.held.previous_key.as_deref().map(|text| self.key_of(text)),
            recorded_at: found.held.recorded_at,
            epoch_at: found.held.epoch_at,
            not_after: found.not_after,
            generation: found.held.seed_generation,
        };

        if found.held.frozen {
            name::Name::Frozen(record)
        } else {
            name::Name::Held(record)
        }
    }

    /// Whether the name is recorded as deleted.
    async fn is_deleted(&self) -> bool {
        let Some(pool) = &self.pool else {
            return self.memory().snapshot().names.get(&self.site) == Some(&name::Name::Deleted);
        };

        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM deleted_site_names WHERE site_name = $1)")
            .bind(&self.site)
            .fetch_one(pool)
            .await
            .expect("read a deleted name")
    }

    /// Whether a key is in the enrolled history.
    async fn is_enrolled(&self, label: &str) -> bool {
        let Some(pool) = &self.pool else {
            return self
                .memory()
                .snapshot()
                .enrolled_keys
                .contains(&Key::parse(&self.digest(label)).expect("a digest"));
        };

        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM enrolled_keys WHERE public_key_sha256 = $1)")
            .bind(self.digest(label))
            .fetch_one(pool)
            .await
            .expect("read a key")
    }

    /// The spec's key for one this case stored.
    fn key_of(&self, text: &str) -> Key {
        KEYS.into_iter()
            .find(|label| self.digest(label) == text)
            .map(key)
            .expect("a key of this case")
    }

    /// The memory store under test.
    fn memory(&self) -> &MemoryStore {
        match &self.store {
            Store::Memory(store) => store,
            Store::Postgres(_) => std::process::abort(),
        }
    }

    /// Change the memory store's state.
    fn edit<F: FnOnce(&mut Inner)>(&self, change: F) {
        let store = self.memory();
        let mut inner = store.snapshot();
        change(&mut inner);
        store.restore(inner);
    }
}

/// Run one statement.
async fn run(pool: &PgPool, statement: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(statement.to_owned()))
        .execute(pool)
        .await
        .expect("run a statement");
}

/// The record's current key.
const CURRENT: &str = "current";

/// The key the current one replaced.
const PREVIOUS: &str = "previous";

/// A key the record never held.
const OTHER: &str = "other";

/// Every key a request can present or ask for.
const KEYS: [&str; 4] = [CURRENT, PREVIOUS, OTHER, "another"];

/// A certificate whose expiry no store can read.
const UNREADABLE: &str = "unreadable";

/// Both outcomes of signing.
const SIGNS: [Sign; 2] = [Sign::Signed, Sign::Failed];

/// Every pair of a presented and a requested key.
fn pairs() -> Vec<(&'static str, &'static str)> {
    KEYS.into_iter()
        .flat_map(|presented| KEYS.map(|requested| (presented, requested)))
        .collect()
}

/// A label's position in [`KEYS`].
fn position(label: &str) -> usize {
    KEYS.iter().position(|&known| known == label).unwrap_or(KEYS.len())
}

/// The spec's key for a label, the same in every case.
fn key(label: &str) -> Key {
    Key::parse(&format!("{:0>64}", position(label))).expect("a digest")
}

/// The label [`key`] was made from.
fn label(wanted: Key) -> &'static str {
    KEYS.into_iter().find(|label| key(label) == wanted).unwrap_or_default()
}

/// The clock, at a precision both stores keep.
fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc().truncate_to_second()
}

/// When every stored record began.
fn epoch() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH.saturating_add(Duration::days(100))
}

/// A record a token created.
fn record() -> name::Record {
    name::Record {
        id: Uuid::nil(),
        origin: name::Origin::Invite,
        current: key(CURRENT),
        previous: None,
        recorded_at: epoch(),
        epoch_at: epoch(),
        not_after: None,
        generation: None,
    }
}

/// The record a name holds.
fn held(name: &name::Name) -> Option<&name::Record> {
    match name {
        name::Name::Held(record) | name::Name::Frozen(record) => Some(record),
        name::Name::Free | name::Name::Deleted => None,
    }
}

/// The clock the store wrote with, read back from the record.
fn clock(after: &name::Name) -> OffsetDateTime {
    held(after).map_or(OffsetDateTime::UNIX_EPOCH, |record| record.recorded_at)
}

/// A signed certificate and when it expires.
fn leaf() -> (String, Option<OffsetDateTime>) {
    let ca = certs::generate_ca("grid-ca").expect("ca");
    let leaf = certs::generate_dns_cert(&ca, "site", "site").expect("leaf");
    let (_from, until) = certs::cert_validity(&leaf.cert_pem).expect("validity");

    (leaf.cert_pem, Some(until))
}

/// What the signer answers: `certificate`, recorded as certifying `key`, or a refusal.
fn signing(sign: Sign, key: &str, certificate: &str) -> Result<Issued, StoreError> {
    match sign {
        Sign::Signed => Ok(Issued {
            site_name: String::new(),
            certificate: certificate.to_owned(),
            spiffe_id: String::new(),
            public_key_sha256: key.to_owned(),
        }),
        Sign::Failed => Err(StoreError::KeyMismatch),
    }
}

/// What a store says of a mint whose identifier another token has.
const ID_IN_USE: &str = "site token id is already in use";

/// What the memory store says of a mint whose digest another token has.
const DIGEST_IN_USE: &str = "site token digest is already in use";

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
        StoreError::Backend(message) if message == ID_IN_USE => token::Reason::IdInUse,
        // Postgres reports its unique index in its own words.
        StoreError::Backend(message) if message == DIGEST_IN_USE || message.contains("idx_site_tokens_token") => {
            token::Reason::DigestInUse
        },
        StoreError::Backend(_) | StoreError::Refused(_) => panicked(error),
    }
}

/// The name rule's name for a renewal's result.
fn renewed(result: Result<crate::store::Renewed, StoreError>) -> name::Reason {
    match result {
        Ok(renewed) if renewed.action == RenewAction::Rotate => name::Reason::Rotated,
        Ok(_) => name::Reason::Resigned,
        Err(StoreError::KeyMismatch) => name::Reason::SignFailed,
        Err(StoreError::Refused(refused)) => match refused {
            Refusal::UnknownSite => name::Reason::UnknownSite,
            Refusal::KeyReused => name::Reason::KeyReused,
            Refusal::Forked => name::Reason::Forked,
            Refusal::Frozen => name::Reason::Frozen,
            Refusal::Superseded => name::Reason::Superseded,
            Refusal::RecordBehind => name::Reason::RecordBehind,
        },
        Err(error) => panicked(&error),
    }
}

/// Fail on an error no rule names.
#[expect(clippy::panic, reason = "a test helper: no rule names this error")]
fn panicked(error: &StoreError) -> ! {
    panic!("no rule names this error: {error}")
}

/// Token facts for a case; an operation sets the others it varies.
fn token_facts(case: &Case, world: World) -> token::Facts {
    token::Facts {
        name: case.before,
        opt_in: world.opt_in,
        pin: token::Pin::Clear,
        digest: token::Digest::Unused,
        expiry: token::Expiry::Ahead,
        retry: token::Retry::Same,
        sign: Sign::Signed,
        history: History::New,
    }
}

/// Name facts; an operation sets those its rules read.
fn name_facts() -> name::Facts {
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

/// What the renew rules read from a record, the presented and requested keys, and the leaf.
fn renew_facts(record: &name::Record, (presented, requested): (Key, Key), not_before: OffsetDateTime) -> name::Facts {
    let connects_with = if presented == record.current {
        name::ConnectsWith::Current
    } else if Some(presented) == record.previous {
        name::ConnectsWith::Previous
    } else {
        name::ConnectsWith::Stray
    };
    let asks_for = if requested == presented {
        name::AsksFor::SameKey
    } else if requested == record.current {
        name::AsksFor::Current
    } else if Some(requested) == record.previous {
        name::AsksFor::Previous
    } else {
        name::AsksFor::Other
    };
    let leaf = if not_before.saturating_add(RECORD_SKEW) < record.epoch_at {
        name::Leaf::BeforeEpoch
    } else if not_before > record.recorded_at.saturating_add(RECORD_SKEW) {
        name::Leaf::AfterRecord
    } else {
        name::Leaf::Within
    };

    name::Facts {
        connects_with,
        asks_for,
        leaf,
        ..name_facts()
    }
}

/// What the seed rules read from a record and a seed.
fn seed_facts(record: &name::Record, seeded: Key, generation: u64) -> name::Facts {
    name::Facts {
        seed_age: match record.generation {
            Some(applied) if applied > generation => name::SeedAge::Older,
            Some(applied) if applied == generation => name::SeedAge::Same,
            _ => name::SeedAge::Newer,
        },
        seed_key: if seeded == record.current || Some(seeded) == record.previous {
            name::SeedKey::Known
        } else {
            name::SeedKey::Unknown
        },
        ..name_facts()
    }
}
