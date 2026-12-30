//! The publication rules: what one provider's batch does to its learning, and why.
//!
//! ```text
//!   Unqualified --publish, newer and fresh--> Learning --publish--> Learning
//!        ^                                       |
//!        +--unusable, empty, too old, unversioned+
//! ```
//!
//! A provider learns while its publications arrive complete, in order and fresh. Anything
//! else retires what it learned, but never the order it reached, so an old publication
//! cannot come back later.
//!
//! Learning also ends without a batch: when it expires, when a complete response omits the
//! provider, or when its site publishes past it. `Provider::disqualify` does those.

use machine::{Facts, step};

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

/// Whether a provider's observations may train routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Qualification {
    /// They may not; its load still counts.
    Unqualified,

    /// They may, within one learning lifetime.
    Learning,
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// What a batch is.
#[derive(Clone, Copy, Debug)]
pub(super) enum Event {
    /// It names its revision.
    Publish,

    /// It names none, as from a publisher older than revisions.
    Report,
}

/// What the rules read of a batch and its provider, computed before the step.
#[derive(Clone, Copy, Debug, Facts)]
pub(super) struct Facts {
    /// Where the publication falls among those seen.
    pub(super) order: Order,

    /// Whether the batch can be used.
    pub(super) payload: Payload,

    /// How old the publication is.
    pub(super) age: Age,

    /// Whether what was learned still applies.
    pub(super) lifetime: Lifetime,

    /// Whether the metrics fit beside those held.
    pub(super) capacity: Capacity,
}

/// Where a publication falls among those seen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Order {
    /// After them, or it names no revision.
    Newer,

    /// The accepted one again, complete.
    Repeated,

    /// An earlier generation of the same object.
    RolledBack,

    /// At or before the newest, but not its repeat.
    Delayed,
}

/// Whether a batch can be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Payload {
    /// Complete, with samples.
    Complete,

    /// Complete, and it says there are none.
    Empty,

    /// Refused in part, incomplete, or past the last serial.
    Unusable,
}

/// How old a publication is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Age {
    /// Within the age bound, or it names no time.
    Fresh,

    /// Outside it.
    TooOld,

    /// Its time cannot be placed on the local clock.
    Unknown,
}

/// Whether what was learned still applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Lifetime {
    /// Same object, generation and publisher, and learned recently.
    Same,

    /// One of them changed, or the learning aged out.
    New,
}

/// Whether the metrics fit beside those held.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Capacity {
    /// They do.
    Fits,

    /// Together they pass the per-provider bound.
    Exceeded,
}

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// What a batch did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reason {
    /// Nothing: a repeat cannot refresh the age.
    Repeated,

    /// Refused: generations never roll back.
    RolledBack,

    /// Refused: a newer one was accepted.
    Delayed,

    /// Refused, and what was held is dropped.
    Unusable,

    /// Accepted: the provider has no load to report.
    Emptied,

    /// Refused: its age is outside the bound.
    TooOld,

    /// Refused: its age is unknown.
    AgeUnknown,

    /// Refused: too many metrics to hold.
    TooManyMetrics,

    /// Accepted, starting a learning lifetime with nothing carried over.
    Started,

    /// Accepted into the current lifetime.
    Continued,

    /// Accepted as load only.
    Unversioned,

    /// Accepted as load only, and what was learned is dropped.
    RevisionLost,
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

use Age::{TooOld, Unknown};
use Capacity::Exceeded;
use Event::{Publish, Report};
use Lifetime::New;
use Order::{Delayed, Repeated, RolledBack};
use Payload::{Empty, Unusable};
use Qualification::{Learning, Unqualified};

/// The state a batch's `event` moves its provider in `state` to, given `facts`, and why.
#[step]
pub(super) fn step(state: Qualification, event: Event, facts: Facts) -> (Qualification, Reason) {
    match state {
        Unqualified => match (event, facts) {
            (Publish, Facts { order: Repeated, .. }) => (Unqualified, Reason::Repeated),
            (Publish, Facts { order: RolledBack, .. }) => (Unqualified, Reason::RolledBack),
            (Publish, Facts { order: Delayed, .. }) => (Unqualified, Reason::Delayed),
            (_, Facts { payload: Unusable, .. }) => (Unqualified, Reason::Unusable),
            (Publish, Facts { payload: Empty, .. }) => (Unqualified, Reason::Emptied),
            (Publish, Facts { age: Unknown, .. }) => (Unqualified, Reason::AgeUnknown),
            (Publish, Facts { age: TooOld, .. }) => (Unqualified, Reason::TooOld),
            (Publish, _) => (Learning, Reason::Started),
            (Report, Facts { capacity: Exceeded, .. }) => (Unqualified, Reason::TooManyMetrics),
            (Report, _) => (Unqualified, Reason::Unversioned),
        },

        Learning => match (event, facts) {
            (Publish, Facts { order: Repeated, .. }) => (Learning, Reason::Repeated),
            (Publish, Facts { order: RolledBack, .. }) => (Learning, Reason::RolledBack),
            (Publish, Facts { order: Delayed, .. }) => (Learning, Reason::Delayed),
            (_, Facts { payload: Unusable, .. }) => (Unqualified, Reason::Unusable),
            (Publish, Facts { payload: Empty, .. }) => (Unqualified, Reason::Emptied),
            (Publish, Facts { age: Unknown, .. }) => (Unqualified, Reason::AgeUnknown),
            (Publish, Facts { age: TooOld, .. }) => (Unqualified, Reason::TooOld),
            // Nothing is carried over, so the metrics always fit.
            (Publish, Facts { lifetime: New, .. }) => (Learning, Reason::Started),
            (Publish, Facts { capacity: Exceeded, .. }) => (Unqualified, Reason::TooManyMetrics),
            (Publish, _) => (Learning, Reason::Continued),
            (Report, _) => (Unqualified, Reason::RevisionLost),
        },
    }
}
