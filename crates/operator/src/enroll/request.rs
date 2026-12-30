//! The enrollment request rules: what the site knows of its invite, and why.
//!
//! ```text
//!   Absent --kept--> Kept --send--> Sent --certificate--> Issued --stored--> Absent
//!                     ^               |                     ^
//!                     +---answered----+--lost--> Unanswered |
//!                     |                            |   ^    |
//!                     |                          send  |    |
//!                     |                            v   |    |
//!                     +--------answered---------- Resent ---+
//! ```
//!
//! An invite is spent once, so a lost answer matters: the signer may have spent it. The
//! request is kept in a Secret before it goes out, and marked unanswered while no definite
//! answer is known. A process that dies while `Sent` or `Resent` therefore reads back
//! `Unanswered`, and sends the same request again.

use machine::{Facts, Reason, machine};

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

/// An enrollment request, as the site knows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Request {
    /// None kept, or one that is no longer usable.
    Absent,

    /// Kept, and the signer holds nothing of it.
    Kept,

    /// Out for the first time.
    Sent,

    /// Sent before with no definite answer: the invite may be spent.
    Unanswered,

    /// Out again after a lost answer.
    Resent,

    /// Answered with a certificate, kept until the identity is stored.
    Issued,
}

impl Request {
    /// Whether the kept request is marked as sent without a definite answer.
    pub(super) const fn marked(self) -> bool {
        matches!(self, Self::Sent | Self::Unanswered | Self::Resent)
    }
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// What happens to a request.
#[derive(Clone, Copy, Debug)]
pub(super) enum Event {
    /// It was read back from its Secret.
    Read,

    /// It is about to go out.
    Send,

    /// The attempt ended.
    Answer(Answer),
}

/// How an attempt to redeem the invite ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Answer {
    /// The signer issued a certificate.
    Certificate,

    /// The signer refused the token.
    TokenRefused,

    /// The signer refused for another reason, or its answer was unusable.
    Refused,

    /// The request may have arrived, but no usable answer came back.
    Lost,

    /// The request never reached the signer.
    NotDelivered,
}

/// What the rules read of a request found in its Secret, computed before the step.
#[derive(Clone, Copy, Debug, Default, Facts)]
pub(super) struct Facts {
    /// Whether it was made for this site, grid CA and invite.
    pub(super) made_for: MadeFor,

    /// Whether the key beside it is its own.
    pub(super) key: Key,

    /// Whether the certificate kept for it, if any, is still valid.
    pub(super) certificate: Certificate,
}

/// What a request was made for.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum MadeFor {
    /// This site, grid CA and invite.
    #[default]
    This,

    /// Another one of them.
    Another,
}

/// Whose key is kept beside a request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Key {
    /// The request's own.
    #[default]
    Own,

    /// Another one's.
    Foreign,
}

/// The certificate kept for a request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Certificate {
    /// Within its validity, or none kept.
    #[default]
    Usable,

    /// Past its validity, or unreadable.
    Expired,
}

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// Why a request moved.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
pub(super) enum Reason {
    /// It is still good to use.
    Resumed,

    /// It was made for another site, grid CA or invite.
    MadeForAnother,

    /// The key kept beside it is not its own.
    KeyForeign,

    /// The certificate kept for it expired.
    CertificateExpired,

    /// It goes out for the first time.
    FirstSend,

    /// It goes out again, with the same key.
    SentAgain,

    /// The signer issued a certificate.
    Issued,

    /// The signer answered, and issued nothing.
    Refused,

    /// The token was refused after a lost answer: that request may have spent it.
    MaybeSpent,

    /// No usable answer came back.
    AnswerLost,

    /// It never reached the signer, so nothing new is known.
    NotDelivered,
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

machine! {
    /// The state `event` moves `state` to, given `facts`; `None` when it does not take `event`.
    pub(super) fn step(Request, Event, Facts) -> Reason;

    state Absent:
        on Read                     => reject
        on Send                     => reject
        on Answer                   => reject

    state Kept:
        on Read:
            made_for Another        => Absent, MadeForAnother
            key Foreign             => Absent, KeyForeign
            otherwise               => stay, Resumed
        on Send                     => Sent, FirstSend
        on Answer                   => reject

    state Sent:
        on Read                     => reject
        on Send                     => reject
        on Answer(Answer):
            Certificate             => Issued, Issued
            TokenRefused | Refused  => Kept, Refused
            Lost                    => Unanswered, AnswerLost
            NotDelivered            => Kept, NotDelivered

    state Unanswered:
        on Read:
            made_for Another        => Absent, MadeForAnother
            key Foreign             => Absent, KeyForeign
            otherwise               => stay, Resumed
        on Send                     => Resent, SentAgain
        on Answer                   => reject

    // The lost answer may still be out there: only a definite one settles it.
    state Resent:
        on Read                     => reject
        on Send                     => reject
        on Answer(Answer):
            Certificate             => Issued, Issued
            TokenRefused            => Unanswered, MaybeSpent
            Refused                 => Kept, Refused
            Lost                    => Unanswered, AnswerLost
            NotDelivered            => Unanswered, NotDelivered

    state Issued:
        on Read:
            made_for Another        => Absent, MadeForAnother
            key Foreign             => Absent, KeyForeign
            certificate Expired     => Absent, CertificateExpired
            otherwise               => stay, Resumed
        on Send                     => reject
        on Answer                   => reject
}
