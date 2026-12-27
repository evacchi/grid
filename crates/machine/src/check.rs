//! The checker: resolves names and proves every `on` block covers each fact combination.

use proc_macro2::Span;
use syn::{Ident, Path};

use crate::{
    guard::Guard,
    spec::{EventDecl, OnBlock, Reason, Rule, Spec},
};

/// Most facts one machine may declare; coverage enumerates `2^MAX_FACTS` combinations.
const MAX_FACTS: usize = 16;

/// A spec whose names resolve and whose `on` blocks are complete.
pub(crate) struct Machine {
    /// The existing enum the states are variants of.
    pub(crate) state_enum: Path,

    /// Declared facts, in order.
    pub(crate) facts: Vec<Ident>,

    /// Event kinds, in order.
    pub(crate) kinds: Vec<KindModel>,

    /// Events of the payload kind, each with its reason.
    pub(crate) events: Vec<EventModel>,

    /// States, in spec order.
    pub(crate) states: Vec<StateModel>,
}

/// One event kind and the `Event` variant generated for it.
pub(crate) struct KindModel {
    /// Name as written, e.g. `probe`.
    pub(crate) name: Ident,

    /// Generated variant, e.g. `Probe`.
    pub(crate) variant: Ident,

    /// The existing enum carried by the kind, if any.
    pub(crate) payload: Option<Path>,
}

/// A payload event and the reason a transition that writes none uses.
pub(crate) struct EventModel {
    /// Variant of the payload enum.
    pub(crate) name: Ident,

    /// Reason declared on the event.
    pub(crate) reason: Reason,
}

/// A state and the cells it accepts.
pub(crate) struct StateModel {
    /// Variant of the state enum.
    pub(crate) name: Ident,

    /// One cell per `on` block.
    pub(crate) cells: Vec<Cell>,
}

/// An `on` block with its event name resolved.
pub(crate) struct Cell {
    /// Index into [`Machine::kinds`].
    pub(crate) kind: usize,

    /// Payload events the block handles; empty for a kind without payload.
    pub(crate) events: Vec<Ident>,

    /// The name after `on`, as written.
    pub(crate) label: Ident,

    /// Rules in order.
    pub(crate) rules: Vec<Rule>,
}

impl Machine {
    /// Index of the payload kind, if the machine has one.
    pub(crate) fn payload_kind(&self) -> Option<usize> {
        self.kinds.iter().position(|kind| kind.payload.is_some())
    }

    /// The reason a payload event declares.
    pub(crate) fn event_reason(&self, event: &Ident) -> Option<&Reason> {
        self.events
            .iter()
            .find(|model| model.name == *event)
            .map(|model| &model.reason)
    }

    /// Kinds `state` accepts, in kind order.
    pub(crate) fn accepted(&self, state: &StateModel) -> Vec<usize> {
        (0..self.kinds.len())
            .filter(|kind| state.cells.iter().any(|cell| cell.kind == *kind))
            .collect()
    }
}

/// Collects errors so one compile reports them all.
#[derive(Default)]
struct Errors(Option<syn::Error>);

impl Errors {
    /// Record an error at `span`.
    fn add<Message: std::fmt::Display>(&mut self, span: Span, message: Message) {
        let error = syn::Error::new(span, message);
        match &mut self.0 {
            Some(first) => first.combine(error),
            None => self.0 = Some(error),
        }
    }

    /// `Ok(value)` when nothing was recorded.
    fn finish<Value>(self, value: Value) -> syn::Result<Value> {
        self.0.map_or(Ok(value), Err)
    }
}

/// Resolve and check a parsed spec.
///
/// # Errors
///
/// Every unknown or repeated name, partly covered event kind, uncovered fact
/// combination and unreachable rule, each at the span that caused it.
pub(crate) fn check(spec: Spec) -> syn::Result<Machine> {
    let mut errors = Errors::default();

    let state_enum = state_enum(&spec, &mut errors);
    check_facts(&spec.facts, &mut errors);
    let kinds = kinds(&spec, &mut errors);
    let events = events(spec.events, &kinds, &mut errors);
    let sets = sets(&spec.sets, &kinds, &events, &mut errors);

    let resolver = Resolver {
        kinds: &kinds,
        events: &events,
        sets: &sets,
        facts: &spec.facts,
        states: &spec.states.iter().map(|state| state.name.clone()).collect::<Vec<_>>(),
    };
    let mut states = Vec::new();
    for state in spec.states {
        if states.iter().any(|seen: &StateModel| seen.name == state.name) {
            errors.add(state.name.span(), format!("state `{}` has a block already", state.name));
            continue;
        }

        let cells = state
            .blocks
            .into_iter()
            .filter_map(|block| resolver.cell(&state.name, block, &mut errors))
            .collect();
        let model = StateModel {
            name: state.name,
            cells,
        };
        resolver.check_kinds(&model, &mut errors);
        states.push(model);
    }

    errors.finish(Machine {
        state_enum: state_enum.unwrap_or_else(|| Path::from(Ident::new("State", Span::call_site()))),
        facts: spec.facts,
        kinds,
        events,
        states,
    })
}

/// The single `state enum` line.
fn state_enum(spec: &Spec, errors: &mut Errors) -> Option<Path> {
    let mut lines = spec.state_enums.iter();
    let first = lines.next().cloned();
    if first.is_none() {
        errors.add(Span::call_site(), "missing `state enum Path;`");
    }

    for extra in lines {
        errors.add(span_of(extra), "only one `state enum` line");
    }

    first
}

/// Facts are unique and few enough to enumerate.
fn check_facts(facts: &[Ident], errors: &mut Errors) {
    for (index, fact) in facts.iter().enumerate() {
        if facts.iter().take(index).any(|earlier| earlier == fact) {
            errors.add(fact.span(), format!("fact `{fact}` is declared twice"));
        }
    }

    if let Some(extra) = facts.get(MAX_FACTS) {
        errors.add(extra.span(), format!("at most {MAX_FACTS} facts"));
    }
}

/// Event kinds with their generated variants; at most one carries a payload.
fn kinds(spec: &Spec, errors: &mut Errors) -> Vec<KindModel> {
    let mut kinds: Vec<KindModel> = Vec::new();
    for kind in &spec.kinds {
        if kinds.iter().any(|seen| seen.name == kind.name) {
            errors.add(
                kind.name.span(),
                format!("event kind `{}` is declared twice", kind.name),
            );
            continue;
        }

        if kind.payload.is_some() && kinds.iter().any(|seen| seen.payload.is_some()) {
            errors.add(kind.name.span(), "only one event kind may carry a payload");
        }

        kinds.push(KindModel {
            variant: Ident::new(&upper_camel(&kind.name.to_string()), kind.name.span()),
            name: kind.name.clone(),
            payload: kind.payload.clone(),
        });
    }

    if kinds.is_empty() {
        errors.add(Span::call_site(), "missing `events { .. }`");
    }

    kinds
}

/// Payload events, each with a reason.
fn events(declared: Vec<EventDecl>, kinds: &[KindModel], errors: &mut Errors) -> Vec<EventModel> {
    let has_payload = kinds.iter().any(|kind| kind.payload.is_some());
    let mut events: Vec<EventModel> = Vec::new();
    for event in declared {
        if !has_payload {
            errors.add(event.name.span(), "`event` lines need an event kind with a payload");
        }

        if events.iter().any(|seen| seen.name == event.name) {
            errors.add(event.name.span(), format!("event `{}` is declared twice", event.name));
            continue;
        }

        let Some(reason) = event.reason else {
            errors.add(
                event.name.span(),
                format!("event `{}` declares no `reason`", event.name),
            );
            continue;
        };
        events.push(EventModel {
            name: event.name,
            reason,
        });
    }

    events
}

/// Event sets flattened to events; a set may name events and earlier sets.
fn sets(
    declared: &[crate::spec::EventSet],
    kinds: &[KindModel],
    events: &[EventModel],
    errors: &mut Errors,
) -> Vec<(Ident, Vec<Ident>)> {
    let mut sets: Vec<(Ident, Vec<Ident>)> = Vec::new();
    for set in declared {
        let taken = kinds.iter().any(|kind| kind.name == set.name)
            || events.iter().any(|event| event.name == set.name)
            || sets.iter().any(|(name, _)| *name == set.name);
        if taken {
            errors.add(set.name.span(), format!("`{}` is already a name", set.name));
            continue;
        }

        let mut members: Vec<Ident> = Vec::new();
        for member in &set.members {
            let found = events
                .iter()
                .find(|event| event.name == *member)
                .map(|event| vec![event.name.clone()])
                .or_else(|| {
                    sets.iter()
                        .find(|(name, _)| name == member)
                        .map(|(_, inner)| inner.clone())
                });
            let Some(found) = found else {
                errors.add(
                    member.span(),
                    format!("`{member}` is not an event or an earlier event set"),
                );
                continue;
            };

            for event in found {
                if members.contains(&event) {
                    errors.add(member.span(), format!("event `{event}` is in set `{}` twice", set.name));
                    continue;
                }
                members.push(event);
            }
        }
        sets.push((set.name.clone(), members));
    }

    sets
}

/// Name tables for resolving `on` blocks.
struct Resolver<'spec> {
    /// Event kinds.
    kinds: &'spec [KindModel],

    /// Payload events.
    events: &'spec [EventModel],

    /// Flattened event sets.
    sets: &'spec [(Ident, Vec<Ident>)],

    /// Declared facts.
    facts: &'spec [Ident],

    /// State block names, the only valid targets.
    states: &'spec [Ident],
}

impl Resolver<'_> {
    /// Resolve one `on` block and check its rules.
    fn cell(&self, state: &Ident, block: OnBlock, errors: &mut Errors) -> Option<Cell> {
        let Some((kind, events)) = self.resolve(&block.event) else {
            errors.add(
                block.event.span(),
                format!("`{}` is not an event kind, event or event set", block.event),
            );
            return None;
        };

        for rule in &block.rules {
            self.check_rule(kind, rule, errors);
        }
        check_coverage(state, &block, errors);

        Some(Cell {
            kind,
            events,
            label: block.event,
            rules: block.rules,
        })
    }

    /// The kind and payload events a name after `on` stands for.
    fn resolve(&self, name: &Ident) -> Option<(usize, Vec<Ident>)> {
        if let Some(kind) = self.kinds.iter().position(|kind| kind.name == *name) {
            let events = if self.kinds.get(kind).is_some_and(|model| model.payload.is_some()) {
                self.events.iter().map(|event| event.name.clone()).collect()
            } else {
                Vec::new()
            };
            return Some((kind, events));
        }

        let payload = self.kinds.iter().position(|kind| kind.payload.is_some())?;
        if self.events.iter().any(|event| event.name == *name) {
            return Some((payload, vec![name.clone()]));
        }

        self.sets
            .iter()
            .find(|(set, _)| set == name)
            .map(|(_, members)| (payload, members.clone()))
    }

    /// Facts are declared, the target is a state, and a reason is known.
    fn check_rule(&self, kind: usize, rule: &Rule, errors: &mut Errors) {
        let mut names = Vec::new();
        if let Some(guard) = &rule.guard {
            guard.collect_facts(&mut names);
        }
        for name in names {
            if !self.facts.contains(name) {
                errors.add(name.span(), format!("`{name}` is not a declared fact"));
            }
        }

        if !self.states.contains(&rule.target) {
            errors.add(
                rule.target.span(),
                format!("`{}` is not a state with a block", rule.target),
            );
        }

        let carries_payload = self.kinds.get(kind).is_some_and(|model| model.payload.is_some());
        if rule.reason.is_none() && !carries_payload {
            errors.add(
                rule.target.span(),
                "this event declares no reason; write `reason Code: \"message\"`",
            );
        }
    }

    /// Each kind is handled in full or not at all, each event once.
    fn check_kinds(&self, state: &StateModel, errors: &mut Errors) {
        for (index, kind) in self.kinds.iter().enumerate() {
            let cells: Vec<&Cell> = state.cells.iter().filter(|cell| cell.kind == index).collect();
            if kind.payload.is_none() {
                for extra in cells.iter().skip(1) {
                    errors.add(
                        extra.label.span(),
                        format!("state `{}` handles `{}` twice", state.name, kind.name),
                    );
                }
                continue;
            }

            let mut handled: Vec<&Ident> = Vec::new();
            for cell in &cells {
                for event in &cell.events {
                    if handled.contains(&event) {
                        errors.add(
                            cell.label.span(),
                            format!("state `{}` handles event `{event}` twice", state.name),
                        );
                        continue;
                    }
                    handled.push(event);
                }
            }

            let Some(first) = cells.first() else {
                continue;
            };
            let missing: Vec<String> = self
                .events
                .iter()
                .filter(|event| !handled.contains(&&event.name))
                .map(|event| format!("`{}`", event.name))
                .collect();
            if !missing.is_empty() {
                errors.add(
                    first.label.span(),
                    format!(
                        "state `{}` handles `{}` in part; missing {}",
                        state.name,
                        kind.name,
                        missing.join(", ")
                    ),
                );
            }
        }
    }
}

/// Every combination of the block's facts reaches a rule, and every rule is reached.
fn check_coverage(state: &Ident, block: &OnBlock, errors: &mut Errors) {
    let mut facts: Vec<&Ident> = Vec::new();
    for rule in &block.rules {
        if let Some(guard) = &rule.guard {
            guard.collect_facts(&mut facts);
        }
    }
    let mut unique: Vec<&Ident> = Vec::new();
    for fact in facts {
        if !unique.contains(&fact) {
            unique.push(fact);
        }
    }
    let Some(combinations) = u32::try_from(unique.len())
        .ok()
        .filter(|count| usize::try_from(*count).is_ok_and(|count| count <= MAX_FACTS))
        .and_then(|count| 1_u32.checked_shl(count))
    else {
        errors.add(
            block.event.span(),
            format!("an `on` block may use at most {MAX_FACTS} facts"),
        );
        return;
    };

    let mut reached = vec![false; block.rules.len()];
    let mut uncovered = Vec::new();
    for combination in 0..combinations {
        let truths: Vec<&Ident> = unique
            .iter()
            .enumerate()
            .filter(|(index, _)| is_set(combination, *index))
            .map(|(_, fact)| *fact)
            .collect();
        let first = block
            .rules
            .iter()
            .position(|rule| rule.guard.as_ref().is_none_or(|guard| guard.holds(&truths)));
        match first.and_then(|index| reached.get_mut(index)) {
            Some(slot) => *slot = true,
            None => uncovered.push(describe(&unique, &truths)),
        }
    }

    if let Some(example) = uncovered.first() {
        errors.add(
            block.event.span(),
            format!(
                "state `{state}` on `{}`: no rule covers {example} ({} of {combinations} combinations); add `otherwise`",
                block.event,
                uncovered.len()
            ),
        );
    }

    for (rule, was_reached) in block.rules.iter().zip(reached) {
        if !was_reached {
            let guard = rule.guard.as_ref().map_or_else(|| "otherwise".to_owned(), Guard::text);
            errors.add(
                rule.keyword.span(),
                format!(
                    "state `{state}` on `{}`: no fact combination reaches `{guard}`",
                    block.event
                ),
            );
        }
    }
}

/// Whether bit `index` of `combination` is set.
fn is_set(combination: u32, index: usize) -> bool {
    u32::try_from(index)
        .ok()
        .and_then(|shift| combination.checked_shr(shift))
        .is_some_and(|rest| rest & 1 == 1)
}

/// A fact combination as `a and not b`.
fn describe(facts: &[&Ident], truths: &[&Ident]) -> String {
    facts
        .iter()
        .map(|fact| {
            if truths.contains(fact) {
                return fact.to_string();
            }
            format!("not {fact}")
        })
        .collect::<Vec<_>>()
        .join(" and ")
}

/// The generated `Fact` variant for a fact, e.g. `has_gateway` to `HasGateway`.
pub(crate) fn fact_variant(fact: &Ident) -> Ident {
    Ident::new(&upper_camel(&fact.to_string()), fact.span())
}

/// `reconcile_now` to `ReconcileNow`.
fn upper_camel(name: &str) -> String {
    name.split('_')
        .map(|word| {
            let mut chars = word.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_uppercase().chain(chars).collect::<String>()
            })
        })
        .collect()
}

/// The span of a path's last segment.
fn span_of(path: &Path) -> Span {
    path.segments
        .last()
        .map_or_else(Span::call_site, |segment| segment.ident.span())
}

#[cfg(test)]
mod tests {
    use proc_macro2::TokenStream;
    use quote::quote;

    use super::check;

    #[test]
    fn a_complete_spec_passes() {
        let errors = errors(quote! {
            state enum Door;
            facts { locked; }
            events { push; }
            state Closed:
                on push:
                    when locked => Closed reason Locked: "locked"
                    otherwise => Open reason Opened: "opened"
            state Open:
                on push:
                    otherwise => Open reason AlreadyOpen: "already open"
        });

        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn an_uncovered_combination_names_it() {
        let errors = errors(quote! {
            state enum Door;
            facts { locked; jammed; }
            events { push; }
            state Closed:
                on push:
                    when locked and jammed => Closed reason Stuck: "stuck"
                    when not locked => Closed reason Shut: "shut"
        });

        assert_eq!(
            errors,
            ["state `Closed` on `push`: no rule covers locked and not jammed (1 of 4 combinations); add `otherwise`"],
            "the error names the combination no rule covers"
        );
    }

    #[test]
    fn a_shadowed_rule_is_unreachable() {
        let errors = errors(quote! {
            state enum Door;
            facts { locked; jammed; }
            events { push; }
            state Closed:
                on push:
                    when locked => Closed reason Locked: "locked"
                    when locked and jammed => Closed reason Stuck: "stuck"
                    otherwise => Closed reason Shut: "shut"
        });

        assert_eq!(
            errors,
            ["state `Closed` on `push`: no fact combination reaches `locked and jammed`"],
            "a rule behind a wider one is reported"
        );
    }

    #[test]
    fn unknown_names_are_reported() {
        let errors = errors(quote! {
            state enum Door;
            facts { locked; }
            events { push; }
            state Closed:
                on pull:
                    otherwise => Closed reason Shut: "shut"
                on push:
                    when lockd => Ajar reason Shut: "shut"
                    otherwise => Closed reason Shut: "shut"
        });

        assert_eq!(
            errors,
            [
                "`pull` is not an event kind, event or event set",
                "`lockd` is not a declared fact",
                "`Ajar` is not a state with a block",
            ],
            "each unknown name is an error"
        );
    }

    #[test]
    fn a_kind_handled_in_part_is_an_error() {
        let errors = errors(quote! {
            state enum Door;
            events { push: Push; }
            event Hard reason Shoved: "hard";
            event Soft reason Nudged: "soft";
            state Closed:
                on Hard:
                    otherwise => Closed
        });

        assert_eq!(
            errors,
            ["state `Closed` handles `push` in part; missing `Soft`"],
            "a state handles a kind in full or not at all"
        );
    }

    #[test]
    fn an_event_handled_twice_is_an_error() {
        let errors = errors(quote! {
            state enum Door;
            events { push: Push; }
            event Hard reason Shoved: "hard";
            event Soft reason Nudged: "soft";
            events Any = Hard | Soft;
            state Closed:
                on Any:
                    otherwise => Closed
                on Hard:
                    otherwise => Closed
        });

        assert_eq!(
            errors,
            ["state `Closed` handles event `Hard` twice"],
            "one event belongs to one block"
        );
    }

    #[test]
    fn a_rule_without_reason_needs_a_payload_event() {
        let errors = errors(quote! {
            state enum Door;
            events { tick; }
            state Closed:
                on tick:
                    otherwise => Closed
        });

        assert_eq!(
            errors,
            ["this event declares no reason; write `reason Code: \"message\"`"],
            "kinds without payload declare no reason"
        );
    }

    #[test]
    fn otherwise_closes_the_block() {
        let tokens = quote! {
            state enum Door;
            events { tick; }
            state Closed:
                on tick:
                    otherwise => Closed reason Shut: "shut"
                    otherwise => Closed reason Shut: "shut"
        };

        let error = syn::parse2::<crate::spec::Spec>(tokens)
            .err()
            .map(|error| error.to_string());

        assert_eq!(
            error.as_deref(),
            Some("`otherwise` closes the `on` block"),
            "nothing follows otherwise"
        );
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// Every error the checker reports for `tokens`, in order.
    fn errors(tokens: TokenStream) -> Vec<String> {
        let spec = syn::parse2(tokens).unwrap_or_else(|_| std::process::abort());
        check(spec).map_or_else(
            |error| error.into_iter().map(|one| one.to_string()).collect(),
            |_| Vec::new(),
        )
    }
}
