//! `#[step]`: keeps a state machine written as a `match` a plain table of rules.
//!
//! A step takes the state, the event and what the caller read beforehand, and says where
//! the state moves and why. Its body is one `match`:
//!
//! ```text
//! match door {                                                    one block per state
//!     Closed => match (push, facts) {                             first match wins
//!         (_, Facts { lock: Locked }) => Some((Closed, Reason::Locked)),
//!         (_, _) => Some((Open, Reason::Opened)),
//!     },
//!     Open => None,                                               not accepted
//! }
//! ```
//!
//! rustc already checks that the rules cover every case. The attribute adds what it does
//! not: no rule is unreachable, no guard hides a case, and no arm calls out, so the step
//! reads nothing but its arguments. It leaves the function as written, and generates beside it,
//! under `cfg(test)`, `table()`, every rule, and `MERMAID`, a state diagram.
//!
//! ```
//! use machine::{Facts, step};
//!
//! #[derive(Clone, Copy, Debug, PartialEq)]
//! enum Door {
//!     Open,
//!     Closed,
//! }
//!
//! #[derive(Clone, Copy)]
//! struct Push;
//!
//! #[derive(Clone, Copy)]
//! enum Lock {
//!     Locked,
//!     Unlocked,
//! }
//!
//! #[derive(Clone, Copy, Facts)]
//! struct Facts {
//!     lock: Lock,
//! }
//!
//! #[derive(Debug, PartialEq)]
//! enum Reason {
//!     Locked,
//!     Opened,
//! }
//!
//! #[step]
//! fn step(door: Door, _push: Push, facts: Facts) -> Option<(Door, Reason)> {
//!     match door {
//!         Door::Closed => match facts {
//!             Facts { lock: Lock::Locked } => Some((Door::Closed, Reason::Locked)),
//!             Facts {
//!                 lock: Lock::Unlocked,
//!             } => Some((Door::Open, Reason::Opened)),
//!         },
//!         Door::Open => None,
//!     }
//! }
//!
//! let unlocked = Facts {
//!     lock: Lock::Unlocked,
//! };
//! assert_eq!(
//!     step(Door::Closed, Push, unlocked),
//!     Some((Door::Open, Reason::Opened))
//! );
//! ```
//!
//! `#[derive(Facts)]` names each fact after its type, `lock: Lock`, so a rule reads the same
//! wherever it is written. A step refuses facts without it.
//!
//! A step that accepts every event returns `(State, Reason)`, with no `Option`.
//!
//! A state may carry data. An arm builds the next state's from fields, literals and
//! constructors: `Held(Record { current: request.key, ..*record })`.
//!
//! A guard does not compile:
//!
//! ```compile_fail
//! # use machine::step;
//! # enum Door { Open, Closed }
//! # struct Push { hard: bool }
//! # enum Reason { Shoved, Stuck }
//! #[step]
//! fn step(door: Door, push: Push) -> (Door, Reason) {
//!     match door {
//!         Door::Closed if push.hard => (Door::Open, Reason::Shoved),
//!         _ => (Door::Closed, Reason::Stuck),
//!     }
//! }
//! ```
//!
//! # Rules in words
//!
//! `machine!` writes the same step as rules, for a spec people read. The types stay
//! plain Rust; the macro only spells, and lowers to a `#[step]` function:
//!
//! ```
//! mod site {
//!     use machine::{Facts, machine};
//!
//!     #[derive(Clone, Copy, Debug, PartialEq)]
//!     pub struct Record {
//!         pub current: u8,
//!         pub previous: Option<u8>,
//!     }
//!
//!     #[derive(Clone, Copy, Debug, PartialEq)]
//!     pub enum Name {
//!         Free,
//!         Held(Record),
//!     }
//!
//!     #[derive(Clone, Copy, Debug)]
//!     pub struct Request {
//!         pub key: u8,
//!     }
//!
//!     #[derive(Clone, Copy, Debug)]
//!     pub enum Event {
//!         Enroll(Request),
//!         Rotate(Request),
//!     }
//!
//!     #[derive(Clone, Copy, Debug)]
//!     pub enum KeyHistory {
//!         New,
//!         EnrolledBefore,
//!     }
//!
//!     #[derive(Clone, Copy, Debug, Facts)]
//!     pub struct Facts {
//!         pub key_history: KeyHistory,
//!     }
//!
//!     #[derive(Clone, Copy, Debug, PartialEq)]
//!     pub enum Reason {
//!         Enrolled,
//!         Rotated,
//!         Taken,
//!         KeyReused,
//!     }
//!
//!     machine! {
//!         /// The state `event` moves `state` to.
//!         pub fn step(&Name, Event, Facts) -> Reason;
//!
//!         state Free:
//!             on Enroll:
//!                 key_history EnrolledBefore   => stay, KeyReused
//!                 otherwise                    => Held, Enrolled
//!             on Rotate                        => reject
//!
//!         state Held(Record):
//!             on Enroll                        => stay, Taken
//!             on Rotate:
//!                 key_history EnrolledBefore   => stay, KeyReused
//!                 otherwise                    => Held, Rotated
//!
//!         result Enrolled:
//!             current  = event.key
//!             previous = None
//!
//!         result Rotated:
//!             current  = event.key
//!             previous = Some(old.current)
//!     }
//! }
//!
//! use site::{Event, Facts, KeyHistory, Name, Record, Request, step};
//!
//! let held = Name::Held(Record {
//!     current: 1,
//!     previous: None,
//! });
//! let new = Facts {
//!     key_history: KeyHistory::New,
//! };
//! assert_eq!(
//!     step(&held, Event::Rotate(Request { key: 2 }), new).map(|(next, _reason)| next),
//!     Some(Name::Held(Record {
//!         current: 2,
//!         previous: Some(1)
//!     }))
//! );
//! ```
//!
//! - `connects_with Current` requires the fact `connects_with` to be `ConnectsWith::Current`. `A | B` allows either
//!   value, `,` requires both conditions, and `old.origin Invite` reads the state's data. The first matching rule wins.
//! - `state Held(Record) | Frozen(Record):` gives both states the same rules.
//! - `on Probe(Outcome):` lets a rule start with the event's value: `Closed | TimedOut, edit Edited => ..` requires
//!   `Outcome::Closed` or `Outcome::TimedOut`.
//! - `stay` keeps the state and its data. `Held, Rotated` moves to `Held`, with the data `result Rotated:` writes; a
//!   field it does not list keeps its value. `result Redeemed = event` writes all of it at once.
//! - In a result, `old` is the data before the event and `event` is the event's. No line sees another's effect, so
//!   their order does not matter.
//! - The step returns `Option<(State, Reason)>` when some rule says `reject`, and `(State, Reason)` when none does. It
//!   takes the state by value, or borrows it when the header says `&State`.

/// `#[derive(Facts)]`.
mod facts;
/// `machine!`.
mod skin;
/// `#[step]`.
mod step;
/// What `#[step]` generates for tests.
mod table;

use proc_macro::TokenStream;

/// Check a transition function written as one `match`; see the crate docs.
#[proc_macro_attribute]
pub fn step(attr: TokenStream, item: TokenStream) -> TokenStream {
    if !attr.is_empty() {
        return syn::Error::new(proc_macro2::Span::call_site(), "`#[step]` takes no arguments")
            .to_compile_error()
            .into();
    }

    let function = syn::parse_macro_input!(item as syn::ItemFn);
    step::expand(&function)
        .unwrap_or_else(|error| error.to_compile_error())
        .into()
}

/// Write a step's rules in words; see the crate docs.
#[proc_macro]
pub fn machine(input: TokenStream) -> TokenStream {
    let machine = syn::parse_macro_input!(input as skin::Machine);
    skin::expand(&machine)
        .unwrap_or_else(|error| error.to_compile_error())
        .into()
}

/// Require every field of a step's facts to be named after its type, e.g. `asks_for: AsksFor`.
///
/// A fact's type then identifies its field. `#[step]` refuses facts that do not derive this.
#[proc_macro_derive(Facts)]
pub fn derive_facts(input: TokenStream) -> TokenStream {
    let input = syn::parse_macro_input!(input as syn::DeriveInput);
    facts::expand(&input)
        .unwrap_or_else(|error| error.to_compile_error())
        .into()
}
