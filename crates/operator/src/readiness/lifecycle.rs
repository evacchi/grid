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

use machine::{Facts, Reason, machine};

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

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// Why the endpoints read as they do; for the log.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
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

machine! {
    /// What a scrape's `event` makes of the endpoints in `state`, given `facts`.
    pub(super) fn step(Endpoints, Count, Facts) -> Reason;

    state Uncounted | Serving:
        on Zero:
            engine Answering    => Busy, EngineAnswers
            otherwise           => Doubted, FirstZero
        on Some                 => Serving, Counted
        on Missing              => Uncounted, NoCount

    // Zeros while busy count too, so one without an answer is enough.
    state Doubted | Busy:
        on Zero:
            engine Answering    => Busy, EngineAnswers
            otherwise           => Down, ZeroAgain
        on Some                 => Serving, Counted
        on Missing              => Uncounted, NoCount

    state Down:
        on Zero:
            engine Answering    => Busy, EngineAnswers
            otherwise           => stay, ZeroAgain
        on Some                 => Recovering, FirstCount
        on Missing              => Uncounted, NoCount

    state Recovering:
        on Zero:
            engine Answering    => Busy, EngineAnswers
            otherwise           => Down, ZeroAgain
        on Some                 => Serving, Counted
        on Missing              => Uncounted, NoCount
}
