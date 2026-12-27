//! `machine!`: a state machine spec, checked at compile time, expanded to a pure step.
//!
//! A spec names an existing state enum, the boolean facts the caller computes, and
//! the events. Each state block says, per event, which state comes next:
//!
//! ```text
//! state Pending:                          one block per state
//!     on reconcile:                       one cell of the state x event grid
//!         when declared and has_gateway   tried top to bottom
//!             => Connecting reason EndpointsDeclared: "..."
//!         otherwise                       closes the block
//!             => Pending reason AwaitingDiscovery: "..."
//! ```
//!
//! The checker enumerates every combination of the facts a block reads: one no
//! rule covers, or a rule none reaches, is a compile error at that block or rule.
//! A state handles each event kind in full or not at all.
//!
//! Invoke the macro in a module of its own. It generates, each `pub(super)`:
//!
//! - `Fact` and `Facts`: the facts, built with `Facts::new(|fact| ..)`.
//! - `Event` and `EventKind`: one variant per event kind.
//! - `Reason`: every reason code, with `as_str`.
//! - `Transition`: next state, reason and message.
//! - `step(state, event, facts)`: the transition, `None` when the kind is not accepted.
//! - `accepts(state)`: the kinds `state` accepts.
//! - Under `cfg(test)`: `TABLE`, every rule, and `MERMAID`, a state diagram.
//!
//! ```
//! mod door {
//!     #[derive(Clone, Debug, PartialEq)]
//!     pub enum Door {
//!         Open,
//!         Closed,
//!     }
//!
//!     #[derive(Debug)]
//!     pub enum Push {
//!         Hard,
//!         Soft,
//!     }
//!
//!     machine::machine! {
//!         state enum Door;
//!         facts { locked; }
//!         events { tick; push: Push; }
//!
//!         event Hard reason Shoved: "pushed hard";
//!         event Soft reason Nudged: "pushed gently";
//!
//!         state Open:
//!             on tick:
//!                 otherwise => Closed reason SwungShut: "closed by itself"
//!
//!         state Closed:
//!             on push:
//!                 when locked => Closed reason Locked: "the door is locked"
//!                 otherwise   => Open
//!     }
//! }
//!
//! use door::{Door, Event, Fact, Facts, Push, step};
//!
//! let unlocked = Facts::new(|fact| match fact {
//!     Fact::Locked => false,
//! });
//! let next = step(&Door::Closed, Event::Push(&Push::Hard), unlocked);
//! assert_eq!(next.map(|t| t.reason.as_str()), Some("Shoved"));
//! assert!(step(&Door::Open, Event::Push(&Push::Soft), unlocked).is_none());
//! ```

/// Name resolution and coverage.
mod check;
/// Code generation.
mod expand;
/// Guard expressions.
mod guard;
/// Syntax tree and parser.
mod spec;

use proc_macro::TokenStream;

/// Check a state machine spec and expand it to a step function; see the crate docs.
#[proc_macro]
pub fn machine(input: TokenStream) -> TokenStream {
    let spec = syn::parse_macro_input!(input as spec::Spec);
    check::check(spec)
        .map_or_else(|error| error.to_compile_error(), |machine| expand::expand(&machine))
        .into()
}
