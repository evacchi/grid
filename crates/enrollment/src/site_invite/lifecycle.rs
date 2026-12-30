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

use machine::{Facts, Reason, step};

use super::InviteState::{self, Expired, Pending, Ready, Redeemed, Refused, Revoked};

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

    /// The store refused the mint, with this reason and message.
    MintRefused(&'static str, &'static str),
}

use Event::{MintRefused, Minted, Reconcile};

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

use Lifetime::Over;
use TokenRow::{Missing, Spent};
use TokenSecret::Gone;

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// Why an invite moved; for the log, since [`InviteState`] holds the condition reasons.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
pub(super) enum Reason {
    /// An enrollment spent the token.
    #[reason(message = "an enrollment redeemed the token")]
    TokenSpent,

    /// The clock reached the expiry.
    #[reason(message = "the token's lifetime is over")]
    LifetimeOver,

    /// The Secret was deleted.
    #[reason(message = "the token Secret was deleted")]
    SecretGone,

    /// The store dropped a minted token.
    #[reason(message = "the token was revoked in the store")]
    RowGone,

    /// The token is to be minted.
    #[reason(message = "the token is not minted yet")]
    Minting,

    /// The token stands.
    #[reason(message = "the token can still be redeemed")]
    Usable,

    /// The store holds the token.
    #[reason(message = "the store holds the token")]
    TokenMinted,

    /// The store refused it.
    #[reason(message = "the store refused to mint the token")]
    StoreRefused,
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// The state `event` moves an invite in `state` to, given `facts`; `None` when `state` does not take `event`.
#[step]
pub(super) fn step(state: &InviteState, event: Event, facts: Facts) -> Option<Transition<InviteState, Reason>> {
    match state {
        // A missing row is expected here: the mint is still to come.
        Pending | Refused(..) => match (event, facts) {
            (Reconcile, Facts { token_row: Spent, .. }) => to(Redeemed, Reason::TokenSpent),
            (Reconcile, Facts { lifetime: Over, .. }) => to(Expired, Reason::LifetimeOver),
            (Reconcile, Facts { token_secret: Gone, .. }) => to(Revoked, Reason::SecretGone),
            (Reconcile, _) => to(Pending, Reason::Minting),
            (Minted, _) => to(Ready, Reason::TokenMinted),
            (MintRefused(reason, message), _) => to(Refused(reason, message), Reason::StoreRefused),
        },

        Ready => match (event, facts) {
            (Reconcile, Facts { token_row: Spent, .. }) => to(Redeemed, Reason::TokenSpent),
            (Reconcile, Facts { lifetime: Over, .. }) => to(Expired, Reason::LifetimeOver),
            (Reconcile, Facts { token_secret: Gone, .. }) => to(Revoked, Reason::SecretGone),
            (Reconcile, Facts { token_row: Missing, .. }) => to(Revoked, Reason::RowGone),
            (Reconcile, _) => to(Ready, Reason::Usable),
            (Minted, _) => to(Ready, Reason::TokenMinted),
            // The row vanished between the read and the mint, and another token took the name.
            (MintRefused(reason, message), _) => to(Refused(reason, message), Reason::StoreRefused),
        },

        Expired | Redeemed | Revoked => reject(),
    }
}
