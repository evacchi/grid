//! `#[step]`: a state machine written as plain Rust matches, checked and tabulated.
//!
//! A step takes the state, the event and, optionally, the facts the caller
//! computed first. Its body is one `match`; each arm moves to a state, rejects
//! the event, or matches another parameter:
//!
//! ```text
//! match state {                                          one block per state
//!     Closed => match (event, facts) {                   first match wins
//!         (Push, Facts { lock: Locked, .. }) => to(Closed, Reason::Locked),
//!         (Push, _) => to(Open, Reason::Opened),
//!     },
//!     Open => reject(),
//! }
//! ```
//!
//! Facts are enums in a struct that derives `Facts`, which names each field
//! after its type: `lock: Lock`. So rustc checks every combination is covered, and the
//! macro denies `unreachable_patterns`, so a shadowed arm does not compile.
//! The macro refuses guards, which hide coverage, and any call but `to`,
//! `reject` and `binding.reason()`, which keeps the step pure.
//!
//! It generates beside the function, with the function's visibility:
//!
//! - `Transition<State, Reason>`, and `to` and `reject` to build one.
//! - Under `cfg(test)`: `table()`, every rule, and `MERMAID`, a state diagram.
//!
//! `#[derive(Reason)]` gives each reason a status code and message; several
//! variants may share a code.
//!
//! ```
//! mod door {
//!     use machine::{Facts, Reason, step};
//!
//!     #[derive(Clone, Copy, Debug, PartialEq)]
//!     pub enum Door {
//!         Open,
//!         Closed,
//!     }
//!
//!     #[derive(Clone, Copy, Debug)]
//!     pub enum Push {
//!         Hard,
//!         Soft,
//!     }
//!
//!     #[derive(Clone, Copy, Debug)]
//!     pub enum Lock {
//!         Locked,
//!         Unlocked,
//!     }
//!
//!     #[derive(Clone, Copy, Debug, Facts)]
//!     pub struct Facts {
//!         pub lock: Lock,
//!     }
//!
//!     #[derive(Clone, Copy, Debug, PartialEq, Reason)]
//!     pub enum Reason {
//!         #[reason(message = "the door is locked")]
//!         Locked,
//!         #[reason(code = "Opened", message = "pushed hard")]
//!         Shoved,
//!         #[reason(code = "Opened", message = "pushed gently")]
//!         Nudged,
//!     }
//!
//!     trait Reasoned {
//!         fn reason(&self) -> Reason;
//!     }
//!
//!     impl Reasoned for Push {
//!         fn reason(&self) -> Reason {
//!             match self {
//!                 Push::Hard => Reason::Shoved,
//!                 Push::Soft => Reason::Nudged,
//!             }
//!         }
//!     }
//!
//!     use Door::{Closed, Open};
//!     use Lock::Locked;
//!     use Push::{Hard, Soft};
//!
//!     #[step]
//!     pub fn step(door: &Door, push: Push, facts: Facts) -> Option<Transition<Door, Reason>> {
//!         match door {
//!             Closed => match (push, facts) {
//!                 (_, Facts { lock: Locked, .. }) => to(Closed, Reason::Locked),
//!                 (outcome @ (Hard | Soft), _) => to(Open, outcome.reason()),
//!             },
//!             Open => reject(),
//!         }
//!     }
//! }
//!
//! use door::{Door, Facts, Lock, Push, step};
//!
//! let unlocked = Facts {
//!     lock: Lock::Unlocked,
//! };
//! let next = step(&Door::Closed, Push::Soft, unlocked);
//! assert_eq!(
//!     next.map(|t| (t.state, t.reason.code(), t.reason.message())),
//!     Some((Door::Open, "Opened", "pushed gently"))
//! );
//! assert!(step(&Door::Open, Push::Hard, unlocked).is_none());
//! ```
//!
//! A state may carry data. An arm binds it, and builds the next state's data
//! from the step's arguments alone: fields, literals and constructors, no calls.
//!
//! ```
//! mod site {
//!     use machine::{Reason, step};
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
//!         Frozen(Record),
//!     }
//!
//!     #[derive(Clone, Copy, Debug)]
//!     pub enum Event {
//!         Enroll(u8),
//!         Rotate(u8),
//!         Fork,
//!     }
//!
//!     #[derive(Clone, Copy, Debug, PartialEq, Reason)]
//!     pub enum Reason {
//!         #[reason(message = "enrolled")]
//!         Enrolled,
//!         #[reason(message = "the new key is current")]
//!         Rotated,
//!         #[reason(message = "a second holder appeared")]
//!         Forked,
//!     }
//!
//!     use Event::{Enroll, Fork, Rotate};
//!     use Name::{Free, Frozen, Held};
//!
//!     #[step]
//!     pub fn step(name: &Name, event: Event) -> Option<Transition<Name, Reason>> {
//!         match name {
//!             Free => match event {
//!                 Enroll(key) => to(
//!                     Held(Record {
//!                         current: key,
//!                         previous: None,
//!                     }),
//!                     Reason::Enrolled,
//!                 ),
//!                 Rotate(_) | Fork => reject(),
//!             },
//!             Held(record) => match event {
//!                 Rotate(key) => to(
//!                     Held(Record {
//!                         current: key,
//!                         previous: Some(record.current),
//!                     }),
//!                     Reason::Rotated,
//!                 ),
//!                 Fork => to(Frozen(*record), Reason::Forked),
//!                 Enroll(_) => reject(),
//!             },
//!             Frozen(_) => reject(),
//!         }
//!     }
//! }
//!
//! use site::{Event, Name, Record, step};
//!
//! let held = Name::Held(Record {
//!     current: 1,
//!     previous: None,
//! });
//! let rotated = Name::Held(Record {
//!     current: 2,
//!     previous: Some(1),
//! });
//! assert_eq!(
//!     step(&held, Event::Rotate(2)).map(|next| next.state),
//!     Some(rotated)
//! );
//! assert!(step(&rotated, Event::Enroll(3)).is_none());
//! ```

/// `#[derive(Facts)]`.
mod facts;
/// `#[derive(Reason)]`.
mod reason;
/// `#[step]`.
mod step;

use proc_macro::TokenStream;

/// Check a transition function written as plain matches; see the crate docs.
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

/// A status code and message per variant of a fieldless enum.
///
/// Each variant carries `#[reason(message = "..")]`; `code = ".."` defaults to the variant name.
#[proc_macro_derive(Reason, attributes(reason))]
pub fn derive_reason(input: TokenStream) -> TokenStream {
    let input = syn::parse_macro_input!(input as syn::DeriveInput);
    reason::expand(&input)
        .unwrap_or_else(|error| error.to_compile_error())
        .into()
}
