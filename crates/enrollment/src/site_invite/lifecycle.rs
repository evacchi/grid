//! The `SiteInvite` rules: which state a reconcile moves an invite to, and why.
//!
//! ```text
//!   Pending --minted--> Ready ----row spent-----------> Redeemed
//!    |   ^                |  +----lifetime over-------> Expired
//!    |   |                +-------row or Secret gone--> Revoked
//!    |   +--reconcile--+
//!    +--mint refused--> Refused
//! ```
//!
//! `Pending` and `Refused` also retire: to `Redeemed`, `Expired`, or `Revoked` when the
//! Secret is gone. A reconcile that stays `Pending` or `Ready` mints, which is idempotent,
//! and brings the outcome back as a second event.
//!
//! The token machine in `store::lifecycle` says what the store's row does meanwhile.

use machine::{Facts, step};

use super::{
    InviteState::{self, Expired, Pending, Ready, Redeemed, Refused, Revoked},
    MintRefusal,
};

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// What happens to an invite.
#[derive(Clone, Copy, Debug)]
pub(super) enum Event {
    /// The controller read the invite, its Secret and the store.
    Reconcile,

    /// The store holds the token, minted now or before.
    Minted,

    /// The store refused the mint.
    MintRefused(MintRefusal),
}

/// What the rules read besides the invite, computed before the step.
#[derive(Clone, Copy, Debug, Facts)]
pub(super) struct Facts {
    /// The invite's token in the store.
    pub(super) token_row: TokenRow,

    /// Whether the token's lifetime is over.
    pub(super) lifetime: Lifetime,

    /// Whether the Secret holding the token exists.
    pub(super) token_secret: TokenSecret,
}

/// The invite's token in the store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TokenRow {
    /// No row: not minted yet, or revoked.
    Missing,

    /// Not redeemed.
    Unspent,

    /// Redeemed by an enrollment.
    Spent,
}

/// Whether the token's lifetime is over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Lifetime {
    /// The clock has not reached the expiry.
    Running,

    /// It has.
    Over,
}

/// Whether the Secret holding the token exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TokenSecret {
    /// It does.
    Held,

    /// It was deleted: nobody can read the token again.
    Gone,
}

use Event::{MintRefused, Minted, Reconcile};
use Lifetime::Over;
use TokenRow::{Missing, Spent};
use TokenSecret::Gone;

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// Why an invite moved; for the log, since [`InviteState`] holds the condition reasons.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reason {
    /// An enrollment spent the token.
    TokenSpent,

    /// The clock reached the expiry.
    LifetimeOver,

    /// The Secret was deleted.
    SecretGone,

    /// The store dropped a minted token.
    RowGone,

    /// The token is to be minted.
    Minting,

    /// The token stands.
    Usable,

    /// The store holds the token.
    TokenMinted,

    /// The store refused it.
    StoreRefused,
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// The state `event` moves an invite in `state` to, given `facts`, and why; `None` when `state` does not take `event`.
#[step]
pub(super) fn step(state: InviteState, event: Event, facts: Facts) -> Option<(InviteState, Reason)> {
    match state {
        Pending | Refused(_) => match (event, facts) {
            (Reconcile, Facts { token_row: Spent, .. }) => Some((Redeemed, Reason::TokenSpent)),
            (Reconcile, Facts { lifetime: Over, .. }) => Some((Expired, Reason::LifetimeOver)),
            (Reconcile, Facts { token_secret: Gone, .. }) => Some((Revoked, Reason::SecretGone)),
            // A missing row is expected here: the mint is still to come.
            (Reconcile, _) => Some((Pending, Reason::Minting)),
            (Minted, _) => Some((Ready, Reason::TokenMinted)),
            (MintRefused(refusal), _) => Some((Refused(refusal), Reason::StoreRefused)),
        },

        Ready => match (event, facts) {
            (Reconcile, Facts { token_row: Spent, .. }) => Some((Redeemed, Reason::TokenSpent)),
            (Reconcile, Facts { lifetime: Over, .. }) => Some((Expired, Reason::LifetimeOver)),
            (Reconcile, Facts { token_secret: Gone, .. }) => Some((Revoked, Reason::SecretGone)),
            (Reconcile, Facts { token_row: Missing, .. }) => Some((Revoked, Reason::RowGone)),
            (Reconcile, _) => Some((Ready, Reason::Usable)),
            (Minted, _) => Some((Ready, Reason::TokenMinted)),
            // The row vanished between the read and the mint, and another token took the name.
            (MintRefused(refusal), _) => Some((Refused(refusal), Reason::StoreRefused)),
        },

        Expired | Redeemed | Revoked => None,
    }
}
