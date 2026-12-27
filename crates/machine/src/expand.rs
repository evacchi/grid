//! The expander: a checked machine to Rust items.
//!
//! Every generated item is `pub(super)`: a spec lives in a module of its own and
//! its parent calls the step.

use proc_macro2::{Literal, TokenStream};
use quote::{format_ident, quote};
use syn::{Ident, LitInt, LitStr};

use crate::{
    check::{Cell, Machine, StateModel, fact_variant},
    guard::Guard,
    spec::{Reason, Rule},
};

/// Name the step binds a payload event to when a rule takes the event's reason.
const PAYLOAD: &str = "payload";

/// Expand a checked machine.
pub(crate) fn expand(machine: &Machine) -> TokenStream {
    let facts = facts(machine);
    let events = events(machine);
    let reasons = reasons(machine);
    let transition = transition(machine);
    let step = step(machine);
    let accepts = accepts(machine);
    let event_reason = event_reason(machine);
    let table = table(machine);

    quote! {
        #facts
        #events
        #reasons
        #transition
        #step
        #accepts
        #event_reason
        #table
    }
}

// ---------------------------------------------------------------------------
// Facts
// ---------------------------------------------------------------------------

/// `Fact` and `Facts`, when the machine declares facts.
fn facts(machine: &Machine) -> TokenStream {
    if machine.facts.is_empty() {
        return TokenStream::new();
    }

    let variants: Vec<Ident> = machine.facts.iter().map(fact_variant).collect();
    let docs = machine.facts.iter().map(|fact| format!("Fact `{fact}`."));
    let count = Literal::usize_unsuffixed(variants.len());
    let bits = (0..variants.len()).map(|index| {
        let bit = 1_u32
            .checked_shl(u32::try_from(index).unwrap_or(u32::MAX))
            .unwrap_or_default();
        LitInt::new(&format!("0x{bit:04X}"), proc_macro2::Span::call_site())
    });

    quote! {
        /// A boolean the caller computes before a step.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(super) enum Fact {
            #( #[doc = #docs] #variants, )*
        }

        impl Fact {
            /// Every fact, in spec order.
            pub(super) const ALL: [Self; #count] = [#(Self::#variants),*];

            /// This fact's bit in [`Facts`].
            const fn bit(self) -> u32 {
                match self {
                    #( Self::#variants => #bits, )*
                }
            }
        }

        /// The facts that hold for one step.
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub(super) struct Facts {
            /// One bit per [`Fact`].
            bits: u32,
        }

        impl Facts {
            /// Ask `holds` once per fact.
            pub(super) fn new<Holds: Fn(Fact) -> bool>(holds: Holds) -> Self {
                let mut bits = 0;
                for fact in Fact::ALL {
                    if holds(fact) {
                        bits |= fact.bit();
                    }
                }

                Self { bits }
            }

            /// Whether `fact` holds.
            const fn has(self, fact: Fact) -> bool {
                self.bits & fact.bit() != 0
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Events and reasons
// ---------------------------------------------------------------------------

/// `Event` and `EventKind`.
fn events(machine: &Machine) -> TokenStream {
    let has_payload = machine.payload_kind().is_some();
    let lifetime = has_payload.then(|| quote! { <'event> });
    let variants = machine.kinds.iter().map(|kind| {
        let variant = &kind.variant;
        let doc = format!("Event kind `{}`.", kind.name);
        let field = kind.payload.as_ref().map(|payload| quote! { (&'event #payload) });
        quote! { #[doc = #doc] #variant #field }
    });
    let kinds = machine.kinds.iter().map(|kind| {
        let variant = &kind.variant;
        let doc = format!("Event kind `{}`.", kind.name);
        quote! { #[doc = #doc] #variant }
    });

    quote! {
        /// What happened.
        #[derive(Clone, Copy, Debug)]
        pub(super) enum Event #lifetime {
            #(#variants,)*
        }

        /// An [`Event`] without its payload.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(super) enum EventKind {
            #(#kinds,)*
        }
    }
}

/// `Reason` and its codes.
fn reasons(machine: &Machine) -> TokenStream {
    let written = machine
        .states
        .iter()
        .flat_map(|state| &state.cells)
        .flat_map(|cell| &cell.rules)
        .filter_map(|rule| rule.reason.as_ref());
    let declared = machine
        .events
        .iter()
        .map(|event| &event.reason)
        .filter(|_| needs_event_reason(machine));

    let mut codes: Vec<&Ident> = Vec::new();
    for reason in written.chain(declared) {
        if !codes.contains(&&reason.code) {
            codes.push(&reason.code);
        }
    }

    let strings: Vec<LitStr> = codes
        .iter()
        .map(|code| LitStr::new(&code.to_string(), code.span()))
        .collect();

    quote! {
        /// Why a transition was taken; machine-readable and stable.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(super) enum Reason {
            #( #[doc = #strings] #codes, )*
        }

        impl Reason {
            /// The reason code, e.g. for a status field.
            pub(super) const fn as_str(self) -> &'static str {
                match self {
                    #( Self::#codes => #strings, )*
                }
            }
        }
    }
}

/// `Transition`.
fn transition(machine: &Machine) -> TokenStream {
    let state_enum = &machine.state_enum;

    quote! {
        /// The state a step moves to and why.
        #[derive(Clone, Debug, PartialEq)]
        pub(super) struct Transition {
            /// Next state.
            pub(super) state: #state_enum,
            /// Reason code.
            pub(super) reason: Reason,
            /// Human-readable message.
            pub(super) message: &'static str,
        }
    }
}

/// Whether some rule takes its reason from the event.
fn needs_event_reason(machine: &Machine) -> bool {
    machine
        .states
        .iter()
        .flat_map(|state| &state.cells)
        .flat_map(|cell| &cell.rules)
        .any(|rule| rule.reason.is_none())
}

/// `event_reason`, when some rule takes its reason from the event.
fn event_reason(machine: &Machine) -> TokenStream {
    let payload = machine
        .payload_kind()
        .and_then(|kind| machine.kinds.get(kind))
        .and_then(|kind| kind.payload.as_ref());
    let Some(payload) = payload.filter(|_| needs_event_reason(machine)) else {
        return TokenStream::new();
    };

    let groups = merge(machine.events.iter().map(|event| {
        let (code, message) = (&event.reason.code, &event.reason.message);
        (event.name.clone(), quote! { (Reason::#code, #message) })
    }));
    let arms = groups.into_iter().map(|(events, body)| {
        let patterns = events.iter().map(|event| quote! { #payload::#event });
        quote! { #(#patterns)|* => #body, }
    });

    quote! {
        /// The reason an event declares, for rules that write none.
        const fn event_reason(event: &#payload) -> (Reason, &'static str) {
            match event {
                #(#arms)*
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Step and accepts
// ---------------------------------------------------------------------------

/// `step`.
fn step(machine: &Machine) -> TokenStream {
    let state_enum = &machine.state_enum;
    let facts_param = (!machine.facts.is_empty()).then(|| quote! { , facts: Facts });
    let lifetime = machine.payload_kind().map(|_| quote! { <'_> });

    let groups = merge(
        machine
            .states
            .iter()
            .map(|state| (state.name.clone(), state_body(machine, state))),
    );
    let arms = groups.into_iter().map(|(states, body)| {
        let patterns = states.iter().map(|state| quote! { #state_enum::#state });
        quote! { #(#patterns)|* => #body, }
    });

    quote! {
        /// The transition `event` takes from `state` given `facts`.
        ///
        /// `None` when `state` does not accept the event's kind; see [`accepts`].
        pub(super) fn step(state: &#state_enum, event: Event #lifetime #facts_param) -> Option<Transition> {
            match state {
                #(#arms)*
            }
        }
    }
}

/// Whether an arm binds the payload event, for a rule that takes the event's reason.
#[derive(Clone, Copy, PartialEq)]
enum Binding {
    /// `Event::Kind(payload @ ..)`.
    Payload,

    /// No binding.
    Unbound,
}

/// One alternative of an inner match arm: a kind without payload, or payload events.
enum Alternative {
    /// `Event::Kind`.
    Unit(Ident),

    /// `Event::Kind(Payload::A | Payload::B)`.
    Payload(Vec<Ident>),
}

/// The match on `event` for one state.
fn state_body(machine: &Machine, state: &StateModel) -> TokenStream {
    let mut entries: Vec<(Alternative, TokenStream, Binding)> = Vec::new();
    for (index, kind) in machine.kinds.iter().enumerate() {
        let cells: Vec<&Cell> = state.cells.iter().filter(|cell| cell.kind == index).collect();
        if kind.payload.is_none() {
            let body = cells
                .first()
                .map_or_else(|| quote! { None }, |cell| chain(machine, &cell.rules));
            entries.push((Alternative::Unit(kind.variant.clone()), body, Binding::Unbound));
            continue;
        }

        if cells.is_empty() {
            let events = machine.events.iter().map(|event| event.name.clone()).collect();
            entries.push((Alternative::Payload(events), quote! { None }, Binding::Unbound));
            continue;
        }

        for cell in cells {
            let binding = if cell.rules.iter().any(|rule| rule.reason.is_none()) {
                Binding::Payload
            } else {
                Binding::Unbound
            };
            entries.push((
                Alternative::Payload(cell.events.clone()),
                chain(machine, &cell.rules),
                binding,
            ));
        }
    }

    let mut groups: Vec<(Vec<Alternative>, TokenStream, Binding)> = Vec::new();
    for (alternative, body, binding) in entries {
        let key = body.to_string();
        match groups.iter_mut().find(|(_, seen, _)| seen.to_string() == key) {
            Some((alternatives, ..)) => alternatives.push(alternative),
            None => groups.push((vec![alternative], body, binding)),
        }
    }

    let arms = groups
        .into_iter()
        .map(|(alternatives, body, binding)| inner_arm(machine, alternatives, &body, binding));

    quote! {
        match event {
            #(#arms)*
        }
    }
}

/// One arm of the match on `event`.
fn inner_arm(machine: &Machine, alternatives: Vec<Alternative>, body: &TokenStream, binding: Binding) -> TokenStream {
    let mut units = Vec::new();
    let mut events = Vec::new();
    for alternative in alternatives {
        match alternative {
            Alternative::Unit(variant) => units.push(variant),
            Alternative::Payload(more) => events.extend(more),
        }
    }

    let mut patterns: Vec<TokenStream> = units.iter().map(|variant| quote! { Event::#variant }).collect();
    let payload_kind = machine.payload_kind().and_then(|kind| machine.kinds.get(kind));
    if let Some(kind) = payload_kind.filter(|_| !events.is_empty()) {
        let (variant, payload) = (&kind.variant, &kind.payload);
        let names = events.iter().map(|event| quote! { #payload::#event });
        let inner = if events.len() > 1 {
            quote! { (#(#names)|*) }
        } else {
            quote! { #(#names)* }
        };
        let name = format_ident!("{PAYLOAD}");
        patterns.push(if binding == Binding::Payload {
            quote! { Event::#variant(#name @ #inner) }
        } else {
            quote! { Event::#variant(#inner) }
        });
    }

    quote! { #(#patterns)|* => #body, }
}

/// The rules of one `on` block as an `if` chain; coverage makes the last rule unconditional.
fn chain(machine: &Machine, rules: &[Rule]) -> TokenStream {
    let Some((last, guarded)) = rules.split_last() else {
        return quote! { None };
    };

    let mut tokens = outcome(machine, last);
    for rule in guarded.iter().rev() {
        let then = outcome(machine, rule);
        let condition = rule.guard.as_ref().map_or_else(|| quote! { true }, Guard::tokens);
        tokens = quote! {
            if #condition { #then } else { #tokens }
        };
    }

    tokens
}

/// The `Some(Transition { .. })` a rule yields.
fn outcome(machine: &Machine, rule: &Rule) -> TokenStream {
    let state_enum = &machine.state_enum;
    let target = &rule.target;
    let Some(Reason { code, message }) = &rule.reason else {
        let binding = format_ident!("{PAYLOAD}");
        return quote! {{
            let (reason, message) = event_reason(#binding);
            Some(Transition { state: #state_enum::#target, reason, message })
        }};
    };

    quote! {
        Some(Transition { state: #state_enum::#target, reason: Reason::#code, message: #message })
    }
}

/// `accepts`.
fn accepts(machine: &Machine) -> TokenStream {
    let state_enum = &machine.state_enum;
    let groups = merge(machine.states.iter().map(|state| {
        let kinds = machine
            .accepted(state)
            .into_iter()
            .filter_map(|kind| machine.kinds.get(kind))
            .map(|kind| &kind.variant);
        (state.name.clone(), quote! { &[#(EventKind::#kinds),*] })
    }));
    let arms = groups.into_iter().map(|(states, body)| {
        let patterns = states.iter().map(|state| quote! { #state_enum::#state });
        quote! { #(#patterns)|* => #body, }
    });

    quote! {
        /// The event kinds `state` accepts; [`step`] returns `None` for any other.
        pub(super) const fn accepts(state: &#state_enum) -> &'static [EventKind] {
            match state {
                #(#arms)*
            }
        }
    }
}

/// Group keys by identical body, in first-seen order.
fn merge<Entries: Iterator<Item = (Ident, TokenStream)>>(entries: Entries) -> Vec<(Vec<Ident>, TokenStream)> {
    let mut groups: Vec<(Vec<Ident>, TokenStream)> = Vec::new();
    for (key, body) in entries {
        let text = body.to_string();
        match groups.iter_mut().find(|(_, seen)| seen.to_string() == text) {
            Some((keys, _)) => keys.push(key),
            None => groups.push((vec![key], body)),
        }
    }

    groups
}

// ---------------------------------------------------------------------------
// Table and diagram
// ---------------------------------------------------------------------------

/// One row of `TABLE` before merging across states.
#[derive(PartialEq)]
struct Row {
    /// Source states.
    states: Vec<String>,

    /// Event, event kind or event set.
    event: String,

    /// Guard text, or `otherwise`.
    guard: String,

    /// Next state.
    target: String,

    /// Reason code.
    reason: String,

    /// Reason message.
    message: String,
}

/// `Row`, `TABLE` and `MERMAID`, compiled for tests only.
fn table(machine: &Machine) -> TokenStream {
    let rows = rows(machine);
    let entries = rows.iter().map(|row| {
        let Row {
            states,
            event,
            guard,
            target,
            reason,
            message,
        } = row;
        quote! {
            Row {
                states: &[#(#states),*],
                event: #event,
                guard: #guard,
                target: #target,
                reason: #reason,
                message: #message,
            }
        }
    });
    let diagram = mermaid(machine);

    quote! {
        /// One rule of the machine, for documentation and snapshots.
        #[cfg(test)]
        #[derive(Debug)]
        pub(super) struct Row {
            /// Source states.
            pub(super) states: &'static [&'static str],
            /// Event, event kind or event set.
            pub(super) event: &'static str,
            /// Guard as written, or `otherwise`.
            pub(super) guard: &'static str,
            /// Next state.
            pub(super) target: &'static str,
            /// Reason code.
            pub(super) reason: &'static str,
            /// Reason message.
            pub(super) message: &'static str,
        }

        /// Every rule in spec order; identical rules of different states share a row.
        #[cfg(test)]
        pub(super) const TABLE: &[Row] = &[#(#entries),*];

        /// The machine as a Mermaid state diagram.
        #[cfg(test)]
        pub(super) const MERMAID: &str = #diagram;
    }
}

/// Rows in spec order, a rule without reason expanded per event, merged across states.
fn rows(machine: &Machine) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    for state in &machine.states {
        for cell in &state.cells {
            for rule in &cell.rules {
                for row in rule_rows(machine, &state.name, cell, rule) {
                    let same = rows.iter_mut().find(|seen| {
                        seen.event == row.event
                            && seen.guard == row.guard
                            && seen.target == row.target
                            && seen.reason == row.reason
                            && seen.message == row.message
                    });
                    match same {
                        Some(seen) => seen.states.extend(row.states),
                        None => rows.push(row),
                    }
                }
            }
        }
    }

    rows
}

/// The rows one rule contributes.
fn rule_rows(machine: &Machine, state: &Ident, cell: &Cell, rule: &Rule) -> Vec<Row> {
    let guard = rule.guard.as_ref().map_or_else(|| "otherwise".to_owned(), Guard::text);
    let row = |event: &Ident, reason: &Reason| Row {
        states: vec![state.to_string()],
        event: event.to_string(),
        guard: guard.clone(),
        target: rule.target.to_string(),
        reason: reason.code.to_string(),
        message: reason.message.value(),
    };

    if let Some(reason) = &rule.reason {
        return vec![row(&cell.label, reason)];
    }

    cell.events
        .iter()
        .filter_map(|event| machine.event_reason(event).map(|reason| row(event, reason)))
        .collect()
}

/// A Mermaid `stateDiagram-v2`, one edge per distinct state, block and rule.
fn mermaid(machine: &Machine) -> String {
    let mut lines = vec!["stateDiagram-v2".to_owned()];
    for state in &machine.states {
        for cell in &state.cells {
            for rule in &cell.rules {
                let condition = rule
                    .guard
                    .as_ref()
                    .map_or_else(String::new, |guard| format!(" when {}", guard.text()));
                let line = format!("    {} --> {}: {}{condition}", state.name, rule.target, cell.label);
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
        }
    }

    let mut text = lines.join("\n");
    text.push('\n');
    text
}
