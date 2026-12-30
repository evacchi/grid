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

use machine::{Facts, step};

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

use Answer::{Lost, NotDelivered, Refused, TokenRefused};
use Certificate::Expired;
use Event::{Read, Send};
use Key::Foreign;
use MadeFor::Another;
use Request::{Absent, Issued, Kept, Resent, Sent, Unanswered};

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// Why a request moved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

/// The state `event` moves `state` to, given `facts`, and why; `None` when it does not take `event`.
#[step]
pub(super) fn step(state: Request, event: Event, facts: Facts) -> Option<(Request, Reason)> {
    match state {
        Absent => None,

        Kept => match (event, facts) {
            (Read, Facts { made_for: Another, .. }) => Some((Absent, Reason::MadeForAnother)),
            (Read, Facts { key: Foreign, .. }) => Some((Absent, Reason::KeyForeign)),
            (Read, _) => Some((Kept, Reason::Resumed)),
            (Send, _) => Some((Sent, Reason::FirstSend)),
            (Event::Answer(_), _) => None,
        },

        Sent => match event {
            Event::Answer(Answer::Certificate) => Some((Issued, Reason::Issued)),
            Event::Answer(TokenRefused | Refused) => Some((Kept, Reason::Refused)),
            Event::Answer(Lost) => Some((Unanswered, Reason::AnswerLost)),
            Event::Answer(NotDelivered) => Some((Kept, Reason::NotDelivered)),
            Read | Send => None,
        },

        Unanswered => match (event, facts) {
            (Read, Facts { made_for: Another, .. }) => Some((Absent, Reason::MadeForAnother)),
            (Read, Facts { key: Foreign, .. }) => Some((Absent, Reason::KeyForeign)),
            (Read, _) => Some((Unanswered, Reason::Resumed)),
            (Send, _) => Some((Resent, Reason::SentAgain)),
            (Event::Answer(_), _) => None,
        },

        // The lost answer may still be out there: only a definite one settles it.
        Resent => match event {
            Event::Answer(Answer::Certificate) => Some((Issued, Reason::Issued)),
            Event::Answer(TokenRefused) => Some((Unanswered, Reason::MaybeSpent)),
            Event::Answer(Refused) => Some((Kept, Reason::Refused)),
            Event::Answer(Lost) => Some((Unanswered, Reason::AnswerLost)),
            Event::Answer(NotDelivered) => Some((Unanswered, Reason::NotDelivered)),
            Read | Send => None,
        },

        Issued => match (event, facts) {
            (Read, Facts { made_for: Another, .. }) => Some((Absent, Reason::MadeForAnother)),
            (Read, Facts { key: Foreign, .. }) => Some((Absent, Reason::KeyForeign)),
            (
                Read,
                Facts {
                    certificate: Expired, ..
                },
            ) => Some((Absent, Reason::CertificateExpired)),
            (Read, _) => Some((Issued, Reason::Resumed)),
            (Send | Event::Answer(_), _) => None,
        },
    }
}
