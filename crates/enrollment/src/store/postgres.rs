//! Records kept in Postgres.
//!
//! A MaaS deployment already runs one, so this points at that. The one-shot
//! guarantee the in-process backend enforces by holding a lock is enforced here
//! by the schema and a guarded update, because two services sharing a database
//! cannot hold each other's locks.

use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use super::{
    Issued, NewSiteToken, Pin, Refusal, RenewAction, Renewal, Renewed, SeedRecord, Seeded, StoreError,
    lifecycle::{
        History, Key,
        name::{Name, Origin, Record},
        run,
    },
};

/// The site-token table.
static SCHEMA_TOKENS: &str = include_str!("../../db/schema/0001_create_site_tokens.up.sql");
/// The issued-enrollment audit table.
static SCHEMA_ENROLLMENTS: &str = include_str!("../../db/schema/0002_create_site_enrollments.up.sql");
/// Renewal columns on the enrollment table.
static SCHEMA_RENEWAL: &str = include_str!("../../db/schema/0003_site_enrollment_renewal.up.sql");
/// Enrolled-key history and deleted names.
static SCHEMA_HISTORY: &str = include_str!("../../db/schema/0004_enrollment_history.up.sql");
/// The grid CA the records belong to.
static SCHEMA_CA_ANCHOR: &str = include_str!("../../db/schema/0005_grid_ca_anchor.up.sql");
/// Policy fields on invitation tokens.
static SCHEMA_TOKEN_POLICY: &str = include_str!("../../db/schema/0006_site_token_policy.up.sql");
/// Advisory-lock key that serializes schema application across instances.
const SCHEMA_LOCK_KEY: i64 = 0x671D_E401;
/// Advisory-lock class for mints, keyed with a hash of the site name.
const MINT_LOCK_CLASS: i32 = 0x671D_E402;

/// Records held in Postgres.
#[derive(Debug, Clone)]
pub struct PgStore {
    /// Connection pool.
    pool: PgPool,
}

impl PgStore {
    /// Connect and make sure the schema is present.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if the database is unreachable or the
    /// schema cannot be applied.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let pool = Box::pin(PgPool::connect(url)).await.map_err(backend)?;
        // Serialize schema application across instances that start at once. Two
        // connections running the DDL concurrently race on a table's implicit
        // type, which no IF NOT EXISTS prevents. An advisory lock, released when
        // the transaction commits, makes the guarded creates effective.
        let mut tx = Box::pin(pool.begin()).await.map_err(backend)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SCHEMA_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        sqlx::raw_sql(SCHEMA_TOKENS).execute(&mut *tx).await.map_err(backend)?;
        sqlx::raw_sql(SCHEMA_ENROLLMENTS)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        sqlx::raw_sql(SCHEMA_RENEWAL).execute(&mut *tx).await.map_err(backend)?;
        sqlx::raw_sql(SCHEMA_HISTORY).execute(&mut *tx).await.map_err(backend)?;
        sqlx::raw_sql(SCHEMA_CA_ANCHOR)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        sqlx::raw_sql(SCHEMA_TOKEN_POLICY)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(Self { pool })
    }

    /// Record a token, unless the name is held, deleted without opt-in, or pinned by a live token.
    ///
    /// A per-name advisory lock serializes the check and the insert.
    pub(super) async fn mint_site_token(&self, token: NewSiteToken) -> Result<Uuid, StoreError> {
        let token_id = token.token_id.unwrap_or_else(Uuid::new_v4);
        let mut tx = Box::pin(self.pool.begin()).await.map_err(backend)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
            .bind(MINT_LOCK_CLASS)
            .bind(&token.site_name)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        if let Some(held) = sqlx::query(
            "SELECT token_sha256, site_name, grid_network_ref, issued_by, expires_at,
                    allow_deleted_name, public_key_sha256
               FROM site_tokens WHERE id = $1",
        )
        .bind(token_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(backend)?
        {
            let matches = held.try_get::<String, _>("token_sha256").map_err(backend)? == token.token_sha256
                && held.try_get::<String, _>("site_name").map_err(backend)? == token.site_name
                && held.try_get::<String, _>("grid_network_ref").map_err(backend)? == token.grid_network_ref
                && held.try_get::<String, _>("issued_by").map_err(backend)? == token.issued_by
                && same_timestamp_precision(
                    held.try_get::<time::OffsetDateTime, _>("expires_at").map_err(backend)?,
                    token.expires_at,
                )
                && held.try_get::<bool, _>("allow_deleted_name").map_err(backend)? == token.allow_deleted_name
                && held
                    .try_get::<Option<String>, _>("public_key_sha256")
                    .map_err(backend)?
                    == token.public_key_sha256;
            if matches {
                tx.commit().await.map_err(backend)?;
                return Ok(token_id);
            }
            return Err(StoreError::Backend("site token id is already in use".to_owned()));
        }

        let (enrolled, deleted, outstanding): (bool, bool, bool) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM site_enrollments WHERE site_name = $1),
                    EXISTS (SELECT 1 FROM deleted_site_names WHERE site_name = $1),
                    EXISTS (SELECT 1 FROM site_tokens
                             WHERE site_name = $1 AND redeemed_at IS NULL AND expires_at > NOW())",
        )
        .bind(&token.site_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(backend)?;
        if enrolled {
            return Err(StoreError::NameTaken);
        }
        if deleted && !token.allow_deleted_name {
            return Err(StoreError::NameDeleted);
        }
        if outstanding {
            return Err(StoreError::TokenOutstanding);
        }
        sqlx::query(
            "INSERT INTO site_tokens
                 (id, token_sha256, site_name, grid_network_ref, issued_by, expires_at, allow_deleted_name, public_key_sha256)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(token_id)
        .bind(&token.token_sha256)
        .bind(&token.site_name)
        .bind(&token.grid_network_ref)
        .bind(&token.issued_by)
        .bind(token.expires_at)
        .bind(token.allow_deleted_name)
        .bind(&token.public_key_sha256)
        .execute(&mut *tx)
        .await
        .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(token_id)
    }

    /// Revoke a token that has not been redeemed.
    ///
    /// A redeemed token's row is left in place: it is issuance provenance, and
    /// deleting it would neither revoke the certificate nor be recoverable. A
    /// zero-row result means no such outstanding token, reported as not found.
    pub(super) async fn revoke_site_token(&self, token_id: Uuid) -> Result<(), StoreError> {
        let result = sqlx::query("DELETE FROM site_tokens WHERE id = $1 AND redeemed_at IS NULL")
            .bind(token_id)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Whether a usable token has this digest, without consuming it.
    pub(super) async fn token_valid(&self, token_sha256: &str) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "SELECT 1 AS ok FROM site_tokens
              WHERE token_sha256 = $1 AND redeemed_at IS NULL AND expires_at > NOW()",
        )
        .bind(token_sha256)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        Ok(row.is_some())
    }

    /// Return the enrollment that spent this token, if the token row remains.
    pub(super) async fn redeemed_enrollment(&self, token_id: Uuid) -> Result<Option<Uuid>, StoreError> {
        let row = sqlx::query("SELECT redeemed_by FROM site_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?
            .ok_or(StoreError::NotFound)?;
        row.try_get("redeemed_by").map_err(backend)
    }

    /// Redeem a token by digest, sign under its pin, and record the enrollment.
    ///
    /// One transaction covers the guarded consume, the sign, and the audit
    /// insert. A failing sign rolls it back, so the token is spent only when the
    /// certificate is issued; a deleted name revokes it. The guarded
    /// update is the row lock that serializes concurrent redemptions of one token.
    pub(super) async fn redeem_and_issue<F>(&self, token_sha256: &str, sign: F) -> Result<(Uuid, Issued), StoreError>
    where
        F: FnOnce(&Pin) -> Result<Issued, StoreError> + Send,
    {
        let enrollment_id = Uuid::new_v4();
        let mut tx = Box::pin(self.pool.begin()).await.map_err(backend)?;

        let consumed = sqlx::query(
            "UPDATE site_tokens
                SET redeemed_at = NOW(), redeemed_by = $2
              WHERE token_sha256 = $1 AND redeemed_at IS NULL AND expires_at > NOW()
              RETURNING id, site_name, allow_deleted_name, public_key_sha256",
        )
        .bind(token_sha256)
        .bind(enrollment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(backend)?
        .ok_or(StoreError::TokenInvalid)?;
        let token_id: Uuid = consumed.try_get("id").map_err(backend)?;
        let allow_deleted_name: bool = consumed.try_get("allow_deleted_name").map_err(backend)?;
        let pin = Pin {
            site_name: consumed.try_get("site_name").map_err(backend)?,
            public_key_sha256: consumed.try_get("public_key_sha256").map_err(backend)?,
        };

        // Sign inside the transaction. A failure returns here, and the dropped
        // transaction rolls the consume back, so the token is not spent.
        let issued = sign(&pin)?;

        // DO NOTHING keeps the transaction usable to forfeit the token.
        let inserted = sqlx::query(
            "INSERT INTO site_enrollments (id, site_token_id, site_name, public_key_sha256, spiffe_id, not_after)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (site_name) DO NOTHING",
        )
        .bind(enrollment_id)
        .bind(token_id)
        .bind(&pin.site_name)
        .bind(&issued.public_key_sha256)
        .bind(&issued.spiffe_id)
        .bind(issued.not_after())
        .execute(&mut *tx)
        .await
        .map_err(backend)?;
        if inserted.rows_affected() == 0 {
            return Err(StoreError::NameTaken);
        }
        // After the insert, which waits out a racing delete.
        let deleted: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM deleted_site_names WHERE site_name = $1)")
            .bind(&pin.site_name)
            .fetch_one(&mut *tx)
            .await
            .map_err(backend)?;
        if deleted && !allow_deleted_name {
            sqlx::query("DELETE FROM site_enrollments WHERE id = $1")
                .bind(enrollment_id)
                .execute(&mut *tx)
                .await
                .map_err(backend)?;
            return Box::pin(Self::forfeit(tx, token_id, StoreError::NameDeleted)).await;
        }
        if !Self::record_key(&mut tx, &issued.public_key_sha256, &pin.site_name).await? {
            return Err(StoreError::KeyReused);
        }

        tx.commit().await.map_err(backend)?;
        Ok((enrollment_id, issued))
    }

    /// Commit the removal of a token that lost its name, and refuse the redeem with `lost`.
    async fn forfeit(
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        token_id: Uuid,
        lost: StoreError,
    ) -> Result<(Uuid, Issued), StoreError> {
        sqlx::query("DELETE FROM site_tokens WHERE id = $1")
            .bind(token_id)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Err(lost)
    }

    /// Add a key to the enrolled-key history, `false` if it was already there.
    async fn record_key(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        key_sha256: &str,
        site_name: &str,
    ) -> Result<bool, StoreError> {
        let inserted = sqlx::query(
            "INSERT INTO enrolled_keys (public_key_sha256, site_name) VALUES ($1, $2)
             ON CONFLICT (public_key_sha256) DO NOTHING",
        )
        .bind(key_sha256)
        .bind(site_name)
        .execute(&mut **tx)
        .await
        .map_err(backend)?;
        Ok(inserted.rows_affected() == 1)
    }

    /// The name, its record locked for this transaction. A renewal or a seed treats a
    /// deleted name as a free one, so the deleted names are not read.
    async fn locked(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, site_name: &str) -> Result<Name, StoreError> {
        let row = sqlx::query(
            "SELECT id, public_key_sha256, previous_public_key_sha256, frozen_at IS NOT NULL AS frozen,
                    reserved, seed_generation, epoch_at, COALESCE(renewed_at, issued_at) AS recorded_at, not_after
               FROM site_enrollments
              WHERE site_name = $1
                FOR UPDATE",
        )
        .bind(site_name)
        .fetch_optional(&mut **tx)
        .await
        .map_err(backend)?;
        row.map_or(Ok(Name::Free), |row| name_from(&row))
    }

    /// Whether a key was enrolled before, and the database's clock. Read after
    /// [`Self::locked`], so a renewal that waited for the row sees what it waited for.
    async fn history(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        key_sha256: &str,
    ) -> Result<(History, time::OffsetDateTime), StoreError> {
        let row = sqlx::query(
            "SELECT NOW() AS at, EXISTS (SELECT 1 FROM enrolled_keys WHERE public_key_sha256 = $1) AS enrolled",
        )
        .bind(key_sha256)
        .fetch_one(&mut **tx)
        .await
        .map_err(backend)?;
        let history = if row.try_get("enrolled").map_err(backend)? {
            History::Enrolled
        } else {
            History::New
        };

        Ok((history, row.try_get("at").map_err(backend)?))
    }

    /// Write the record a renewal or a seed left, if it changed.
    async fn write(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        site_name: &str,
        (before, after): (&Name, &Name),
    ) -> Result<(), StoreError> {
        let Some(record) = after.record() else {
            return Ok(());
        };
        if before == after {
            return Ok(());
        }

        let generation = record.generation.map(i64::try_from).transpose().map_err(backend)?;
        let written = if before.record().is_some() {
            // `renewed_at` stays unset until the record takes a new key.
            sqlx::query(
                "UPDATE site_enrollments
                    SET public_key_sha256 = $2, previous_public_key_sha256 = $3,
                        renewed_at = CASE WHEN COALESCE(renewed_at, issued_at) = $4 THEN renewed_at ELSE $4 END,
                        frozen_at = CASE WHEN $5 THEN COALESCE(frozen_at, NOW()) END,
                        seed_generation = $6, epoch_at = $7, not_after = $8
                  WHERE site_name = $1",
            )
            .bind(site_name)
            .bind(record.current.hex())
            .bind(record.previous.map(Key::hex))
            .bind(record.recorded_at)
            .bind(matches!(after, Name::Frozen(_)))
            .bind(generation)
            .bind(record.epoch_at)
            .bind(record.not_after)
        } else {
            sqlx::query(
                "INSERT INTO site_enrollments
                     (id, site_token_id, site_name, public_key_sha256, spiffe_id, renewed_at, reserved, seed_generation,
                      epoch_at)
                 VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(record.id)
            .bind(site_name)
            .bind(record.current.hex())
            .bind(certs::spiffe_id(site_name))
            .bind(record.recorded_at)
            .bind(record.origin == Origin::Bootstrap)
            .bind(generation)
            .bind(record.epoch_at)
        };
        written.execute(&mut **tx).await.map_err(backend)?;
        Ok(())
    }

    /// Run a renewal on the name's locked record, and write what the rules leave.
    ///
    /// The row lock serializes renewals of one name, so two retries cannot both rotate.
    /// A fork commits the freeze before it is refused.
    pub(super) async fn renew_and_issue<F>(&self, renewal: &Renewal, sign: F) -> Result<Renewed, StoreError>
    where
        F: FnOnce() -> Result<Issued, StoreError> + Send,
    {
        let mut tx = Box::pin(self.pool.begin()).await.map_err(backend)?;
        let before = Box::pin(Self::locked(&mut tx, &renewal.site_name)).await?;
        let read = Self::history(&mut tx, &renewal.requested_key).await?;
        let ran = run::renew(&before, renewal, read, sign)?;

        // Another name may have enrolled the key since it was read; the insert decides.
        let rotated = matches!(&ran.result, Ok(renewed) if renewed.action == RenewAction::Rotate);
        if rotated && !Self::record_key(&mut tx, &renewal.requested_key, &renewal.site_name).await? {
            return Err(Refusal::KeyReused.into());
        }
        Box::pin(Self::write(&mut tx, &renewal.site_name, (&before, &ran.after))).await?;
        tx.commit().await.map_err(backend)?;
        ran.result
    }

    /// Run a verified seed on a reserved name's locked record.
    pub(super) async fn seed_reserved(&self, seed: &SeedRecord) -> Result<Seeded, StoreError> {
        let mut tx = Box::pin(self.pool.begin()).await.map_err(backend)?;
        let before = Box::pin(Self::locked(&mut tx, &seed.site_name)).await?;
        let (_history, at) = Self::history(&mut tx, &seed.key_sha256).await?;
        let (after, seeded) = run::seed(&before, seed, at)?;

        Box::pin(Self::write(&mut tx, &seed.site_name, (&before, &after))).await?;
        if matches!(seeded, Seeded::Registered | Seeded::Reset { .. }) {
            Self::record_key(&mut tx, &seed.key_sha256, &seed.site_name).await?;
        }
        tx.commit().await.map_err(backend)?;
        Ok(seeded)
    }

    /// Read a name's record without locking it.
    pub(super) async fn enrollment(&self, site_name: &str) -> Result<Option<super::EnrollmentRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, public_key_sha256, previous_public_key_sha256, frozen_at IS NOT NULL AS frozen, reserved,
                    seed_generation, epoch_at, COALESCE(renewed_at, issued_at) AS recorded_at, renewed_at, not_after
               FROM site_enrollments
              WHERE site_name = $1",
        )
        .bind(site_name)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        let Some(row) = row else {
            return Ok(None);
        };

        Ok(name_from(&row)?.enrollment(row.try_get("renewed_at").map_err(backend)?))
    }

    /// Delete a name's record and record the name as deleted, in one statement.
    pub(super) async fn delete_enrollment(&self, site_name: &str) -> Result<(), StoreError> {
        let deleted = sqlx::query(
            "WITH deleted AS (DELETE FROM site_enrollments WHERE site_name = $1 RETURNING site_name)
             INSERT INTO deleted_site_names (site_name) SELECT site_name FROM deleted
             ON CONFLICT (site_name) DO UPDATE SET deleted_at = NOW()",
        )
        .bind(site_name)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        if deleted.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// The recorded grid CA fingerprint, if any.
    pub(super) async fn recorded_ca(&self) -> Result<Option<String>, StoreError> {
        sqlx::query_scalar("SELECT fingerprint_sha256 FROM grid_ca_anchor")
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)
    }

    /// Record `fingerprint` if `expected` is what is recorded now; guarded so racing replicas cannot both win.
    pub(super) async fn swap_recorded_ca(&self, expected: Option<&str>, fingerprint: &str) -> Result<bool, StoreError> {
        let written = match expected {
            None => {
                sqlx::query("INSERT INTO grid_ca_anchor (fingerprint_sha256) VALUES ($1) ON CONFLICT (id) DO NOTHING")
                    .bind(fingerprint)
                    .execute(&self.pool)
                    .await
            },
            Some(expected) => {
                sqlx::query(
                    "UPDATE grid_ca_anchor SET fingerprint_sha256 = $2, recorded_at = NOW()
                      WHERE fingerprint_sha256 = $1",
                )
                .bind(expected)
                .bind(fingerprint)
                .execute(&self.pool)
                .await
            },
        };
        Ok(written.map_err(backend)?.rows_affected() == 1)
    }

    /// Ping the pool, for the readiness probe.
    pub(super) async fn ready(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }
}

/// The name in a `site_enrollments` row.
fn name_from(row: &sqlx::postgres::PgRow) -> Result<Name, StoreError> {
    let current: String = row.try_get("public_key_sha256").map_err(backend)?;
    let previous: Option<String> = row.try_get("previous_public_key_sha256").map_err(backend)?;
    let generation: Option<i64> = row.try_get("seed_generation").map_err(backend)?;
    let record = Record {
        id: row.try_get("id").map_err(backend)?,
        origin: if row.try_get("reserved").map_err(backend)? {
            Origin::Bootstrap
        } else {
            Origin::Invite
        },
        current: Key::parse(&current)?,
        previous: previous.as_deref().map(Key::parse).transpose()?,
        recorded_at: row.try_get("recorded_at").map_err(backend)?,
        epoch_at: row.try_get("epoch_at").map_err(backend)?,
        not_after: row.try_get("not_after").map_err(backend)?,
        generation: generation.and_then(|value| u64::try_from(value).ok()),
    };

    if row.try_get("frozen").map_err(backend)? {
        return Ok(Name::Frozen(record));
    }
    Ok(Name::Held(record))
}

/// Wrap any backend failure.
/// Postgres stores `TIMESTAMPTZ` at microsecond precision.
fn same_timestamp_precision(left: time::OffsetDateTime, right: time::OffsetDateTime) -> bool {
    left.unix_timestamp_nanos() / 1_000 == right.unix_timestamp_nanos() / 1_000
}

/// Convert a database error without dropping its diagnostic.
fn backend<E: std::fmt::Display>(err: E) -> StoreError {
    StoreError::Backend(err.to_string())
}
