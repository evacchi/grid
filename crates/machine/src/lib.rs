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

/// `#[derive(Facts)]`.
mod facts;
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
