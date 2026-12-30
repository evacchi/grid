//! The ready-endpoint rules: what a provider's counts say of its endpoints, and why.
//!
//! ```text
//!             zero                    zero
//!   Serving --------> Doubted ----------------> Down --some--> Recovering --some--> Serving
//!                        |                       ^  |              |
//!                        +--zero, answering--> Busy-+-----zero-----+
//! ```
//!
//! One scrape can catch a pod between its metrics going stale and a fresh one, and a pool
//! that just drained can read ready once before its first request lands. So it takes two
//! scrapes to go down, and two to come back.
//!
//! `Busy` is a zero while the engine answers. The EPP counts endpoints whose metrics are
//! fresh, so a saturated engine whose /metrics answers late reads as zero while it serves.

use machine::{Facts, step};

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

/// What the latest scrapes say of a provider's endpoints.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Endpoints {
    /// No count to read: reachable is all that is known.
    #[default]
    Uncounted,

    /// The latest scrape counted some.
    Serving,

    /// One scrape counted zero.
    Doubted,

    /// The latest scrape counted zero, but the engine answers.
    Busy,

    /// None ready: the provider is excluded.
    Down,

    /// One scrape counted some since it was down; still excluded.
    Recovering,
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// What a successful scrape counted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Count {
    /// Zero ready endpoints.
    Zero,

    /// At least one.
    Some,

    /// The scrape carried no count.
    Missing,
}

/// What the rules read besides the count, computed before the step.
#[derive(Clone, Copy, Debug, Facts)]
pub(super) struct Facts {
    /// Whether the engine answered a request lately.
    pub(super) engine: Engine,
}

/// Whether the engine answered a request lately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Engine {
    /// It did, within [`PROGRESS_WINDOW`](super::PROGRESS_WINDOW).
    Answering,

    /// It did not.
    Silent,
}

use Count::{Missing, Zero};
use Endpoints::{Busy, Doubted, Down, Recovering, Serving, Uncounted};
use Engine::Answering;

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// Why the endpoints read as they do; for the log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reason {
    /// A scrape counted some.
    Counted,

    /// The first count since it was down: one more readmits it.
    FirstCount,

    /// The scrape carried no count.
    NoCount,

    /// The first zero: one more excludes it.
    FirstZero,

    /// Zero again, with no answer from the engine.
    ZeroAgain,

    /// Zero, but the engine answers. This also readmits a provider that is down: exclusion
    /// stops its traffic, so waiting for the count to return could wait forever.
    EngineAnswers,
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// What a scrape's `count` makes of the endpoints in `state`, given `facts`, and why.
#[step]
pub(super) fn step(state: Endpoints, count: Count, facts: Facts) -> (Endpoints, Reason) {
    match state {
        Uncounted | Serving => match (count, facts) {
            (Zero, Facts { engine: Answering }) => (Busy, Reason::EngineAnswers),
            (Zero, _) => (Doubted, Reason::FirstZero),
            (Count::Some, _) => (Serving, Reason::Counted),
            (Missing, _) => (Uncounted, Reason::NoCount),
        },

        // One more zero is enough: zeros while busy count too.
        Doubted | Busy | Recovering => match (count, facts) {
            (Zero, Facts { engine: Answering }) => (Busy, Reason::EngineAnswers),
            (Zero, _) => (Down, Reason::ZeroAgain),
            (Count::Some, _) => (Serving, Reason::Counted),
            (Missing, _) => (Uncounted, Reason::NoCount),
        },

        Down => match (count, facts) {
            (Zero, Facts { engine: Answering }) => (Busy, Reason::EngineAnswers),
            (Zero, _) => (Down, Reason::ZeroAgain),
            (Count::Some, _) => (Recovering, Reason::FirstCount),
            (Missing, _) => (Uncounted, Reason::NoCount),
        },
    }
}
