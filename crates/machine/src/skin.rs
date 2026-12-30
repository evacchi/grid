//! `machine!`: a step's rules in words, lowered to a `#[step]` function.
//!
//! ```text
//! state Held(Record):                                Name::Held(old) => match event {
//!     on Renew:                                          Event::Renew(event) => match facts {
//!         connects_with Stray => stay, Forked                Facts { connects_with: ConnectsWith::Stray { .. }, .. }
//!                                                                => (Name::Held(*old), Reason::Forked),
//!         otherwise => Held, Rotated                         _ => (Name::Held(Record { current: event.key, ..*old }),
//!                                                                   Reason::Rotated),
//!                                                        },
//!                                                    }
//! result Rotated:
//!     current = event.key
//! ```
//!
//! The step returns `Option<(State, Reason)>` when some rule says `reject`, and
//! `(State, Reason)` when none does.
//!
//! This module only spells: `#[step]` keeps the step pure, and rustc checks that the
//! rules cover every case. Generated tokens carry the span of the words they come from,
//! so both report on the rule as written.

use proc_macro2::{Span, TokenStream};
use quote::{ToTokens as _, quote, quote_spanned};
use syn::{
    Attribute, Expr, Ident, Path, Token, Visibility,
    parse::{Parse, ParseStream},
    punctuated::Punctuated,
};

/// The words that open a block; none can name a fact.
const BLOCKS: [&str; 3] = ["state", "on", "result"];

/// The state's data before the event, in rules and results.
const OLD: &str = "old";

/// The event's data, in rules and results.
const EVENT: &str = "event";

/// A whole `machine!`.
pub(crate) struct Machine {
    /// Attributes and docs of the step.
    attrs: Vec<Attribute>,

    /// The step's visibility.
    vis: Visibility,

    /// The step's name.
    name: Ident,

    /// The state, event, facts and reason types.
    types: Types,

    /// One block per state.
    states: Vec<State>,

    /// What results write.
    results: Vec<Outcome>,
}

/// The types a step works on.
struct Types {
    /// The state enum.
    state: Ident,

    /// The `&` of `&State`, when the step borrows it.
    borrowed: Option<Token![&]>,

    /// The event enum.
    event: Ident,

    /// The facts struct.
    facts: Ident,

    /// The reason enum.
    reason: Ident,
}

/// `state Held(Record):` and its events; `state Held(Record) | Frozen(Record):` is one of these each.
struct State {
    /// The variant.
    name: Ident,

    /// The type of the data it carries.
    data: Option<Path>,

    /// One block per event.
    events: Vec<On>,
}

/// `on Renew:` and its rules, first match wins.
#[derive(Clone)]
struct On {
    /// The variant.
    event: Ident,

    /// The type of the data its rules match: `on Probe(Outcome):`.
    data: Option<Path>,

    /// The rules; one without conditions when written `on Renew => ..`.
    rules: Vec<Rule>,
}

/// `connects_with Current, asks_for Previous => stay, KeyReused`.
#[derive(Clone)]
struct Rule {
    /// Where the rule starts: its first word, or `otherwise`.
    start: Span,

    /// Conditions that must all hold; none for `otherwise`.
    conditions: Vec<Condition>,

    /// What the rule does.
    then: Then,
}

/// `token Absent | Expired`, `old.origin Invite`, or the event's own `Verified | PinMismatch`.
#[derive(Clone)]
struct Condition {
    /// What it reads.
    source: Source,

    /// The field, named after its type; none when the values are the event's.
    word: Option<Ident>,

    /// The variants that satisfy it.
    values: Vec<Ident>,
}

/// What a condition reads.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Source {
    /// The facts.
    Facts,

    /// The state's data.
    Old,

    /// The event's data, which is one of the values.
    Event,
}

/// The right-hand side of a rule.
#[derive(Clone)]
enum Then {
    /// `reject`: the state does not take the event.
    Reject(Span),

    /// `stay, KeyReused`: same state, same data.
    Stay(Ident),

    /// `Held, Rotated`: this state, with what the result writes.
    Go(Ident, Ident),
}

/// `result Rotated:`, the data a result writes.
struct Outcome {
    /// The reason.
    name: Ident,

    /// The data.
    writes: Writes,
}

/// The next state's data.
enum Writes {
    /// `result Redeemed = event`: all of it.
    Whole(Box<Expr>),

    /// `field = value` lines: the others keep their value.
    Fields(Vec<(Ident, Expr)>),
}

impl Parse for Machine {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let attrs = input.call(Attribute::parse_outer)?;
        let vis = input.parse()?;
        input.parse::<Token![fn]>()?;
        let name = input.parse()?;
        let types = input.parse()?;

        let mut machine = Self {
            attrs,
            vis,
            name,
            types,
            states: Vec::new(),
            results: Vec::new(),
        };
        while !input.is_empty() {
            if at(input, "state") {
                machine.states.extend(states(input)?);
            } else if at(input, "result") {
                machine.results.push(input.parse()?);
            } else {
                return Err(input.error("expected `state Name:` or `result Name:`"));
            }
        }

        Ok(machine)
    }
}

impl Parse for Types {
    /// `(State, Event, Facts) -> Reason;`, or `&State`.
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let list;
        syn::parenthesized!(list in input);
        let borrowed = list.parse()?;
        let names = Punctuated::<Ident, Token![,]>::parse_terminated(&list)?;
        input.parse::<Token![->]>()?;
        let reason: Ident = input.parse()?;
        input.parse::<Token![;]>()?;

        let mut names = names.into_iter();
        let (Some(state), Some(event), Some(facts), None) = (names.next(), names.next(), names.next(), names.next())
        else {
            return Err(syn::Error::new(
                reason.span(),
                "a machine is `fn step(State, Event, Facts) -> Reason;`",
            ));
        };
        Ok(Self {
            state,
            borrowed,
            event,
            facts,
            reason,
        })
    }
}

/// `state Active | Unreachable:`, one [`State`] each, with the same events.
fn states(input: ParseStream<'_>) -> syn::Result<Vec<State>> {
    input.parse::<Ident>()?;
    let mut names = vec![(input.parse::<Ident>()?, carried(input)?)];
    while input.peek(Token![|]) {
        input.parse::<Token![|]>()?;
        names.push((input.parse()?, carried(input)?));
    }
    input.parse::<Token![:]>()?;

    let mut events: Vec<On> = Vec::new();
    while at(input, "on") {
        events.push(input.parse()?);
    }
    if events.is_empty() {
        return Err(input.error("expected `on Event:`"));
    }
    Ok(names
        .into_iter()
        .map(|(name, data)| State {
            name,
            data,
            events: events.clone(),
        })
        .collect())
}

/// The type in `Held(Record)`; `None` when the variant is named alone.
fn carried(input: ParseStream<'_>) -> syn::Result<Option<Path>> {
    if !input.peek(syn::token::Paren) {
        return Ok(None);
    }

    let data;
    syn::parenthesized!(data in input);
    data.parse().map(Some)
}

impl Parse for On {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        input.parse::<Ident>()?;
        let event: Ident = input.parse()?;
        let data = carried(input)?;
        if input.peek(Token![=>]) {
            let only = Rule {
                start: event.span(),
                conditions: Vec::new(),
                then: input.parse()?,
            };
            return Ok(Self {
                event,
                data,
                rules: vec![only],
            });
        }

        input.parse::<Token![:]>()?;
        let mut rules = Vec::new();
        while !input.is_empty() && !BLOCKS.iter().any(|block| at(input, block)) {
            rules.push(input.parse()?);
        }
        Ok(Self { event, data, rules })
    }
}

impl Parse for Rule {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let start = input.span();
        let mut conditions = Vec::new();
        if at(input, "otherwise") {
            input.parse::<Ident>()?;
        } else {
            conditions.push(input.parse()?);
            while input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
                conditions.push(input.parse()?);
            }
        }

        Ok(Self {
            start,
            conditions,
            then: input.parse()?,
        })
    }
}

impl Parse for Condition {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let (source, word, first) = if at(input, OLD) && input.peek2(Token![.]) {
            input.parse::<Ident>()?;
            input.parse::<Token![.]>()?;
            let (word, first) = field(input)?;
            (Source::Old, Some(word), first)
        } else if capitalized(input) {
            (Source::Event, None, input.parse()?)
        } else {
            let (word, first) = field(input)?;
            (Source::Facts, Some(word), first)
        };

        let mut values = vec![first];
        while input.peek(Token![|]) {
            input.parse::<Token![|]>()?;
            values.push(input.parse()?);
        }
        Ok(Self { source, word, values })
    }
}

/// `asks_for Previous`: a field and the first value it may have.
fn field(input: ParseStream<'_>) -> syn::Result<(Ident, Ident)> {
    let word: Ident = input.parse()?;
    if !input.peek(Ident) {
        return Err(input.error(format!("expected a value: `{word} SomeValue`")));
    }

    Ok((word, input.parse()?))
}

impl Parse for Then {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        input.parse::<Token![=>]>()?;
        let target: Ident = input.parse()?;
        if target == "reject" {
            return Ok(Self::Reject(target.span()));
        }
        if !input.peek(Token![,]) {
            return Err(syn::Error::new(
                target.span(),
                "a rule ends in `stay, Reason`, `State, Reason` or `reject`",
            ));
        }
        input.parse::<Token![,]>()?;

        let reason = input.parse()?;
        if target == "stay" {
            return Ok(Self::Stay(reason));
        }
        Ok(Self::Go(target, reason))
    }
}

impl Parse for Outcome {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        input.parse::<Ident>()?;
        let name = input.parse()?;
        if input.peek(Token![=]) {
            input.parse::<Token![=]>()?;
            let writes = Writes::Whole(Box::new(input.parse()?));
            return Ok(Self { name, writes });
        }

        input.parse::<Token![:]>()?;
        let mut fields = Vec::new();
        while input.peek(Ident) && input.peek2(Token![=]) {
            let field = input.parse()?;
            input.parse::<Token![=]>()?;
            fields.push((field, input.parse()?));
        }
        if fields.is_empty() {
            return Err(input.error("expected `field = value`"));
        }
        Ok(Self {
            name,
            writes: Writes::Fields(fields),
        })
    }
}

/// Lower a machine to its `#[step]` function.
///
/// # Errors
///
/// A state, result or data the rules name but the machine does not declare, or the reverse.
pub(crate) fn expand(machine: &Machine) -> syn::Result<TokenStream> {
    for (place, outcome) in machine.results.iter().enumerate() {
        if machine.results.iter().take(place).any(|seen| seen.name == outcome.name) {
            return Err(syn::Error::new(outcome.name.span(), "this result is declared twice"));
        }
        if !machine.reaches(&outcome.name) {
            return Err(syn::Error::new(outcome.name.span(), "no rule has this result"));
        }
    }

    let arms = machine
        .states
        .iter()
        .map(|state| machine.state(state))
        .collect::<syn::Result<Vec<_>>>()?;
    let Machine {
        attrs,
        vis,
        name,
        types:
            Types {
                state,
                borrowed,
                event,
                facts,
                reason,
            },
        ..
    } = machine;
    let moved = quote! { (#state, #reason) };
    let returned = if machine.refuses() {
        quote! { Option<#moved> }
    } else {
        moved
    };
    // A state with no block is reported on the state type.
    let states = Ident::new("state", state.span());

    Ok(quote! {
        #(#attrs)*
        #[allow(clippy::rest_pat_in_fully_bound_structs, reason = "the macro cannot see how many facts there are")]
        #[::machine::step]
        #vis fn #name(state: #borrowed #state, event: #event, facts: #facts) -> #returned {
            match #states {
                #(#arms)*
            }
        }
    })
}

impl Machine {
    /// Every rule.
    fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.states
            .iter()
            .flat_map(|state| &state.events)
            .flat_map(|on| &on.rules)
    }

    /// Whether some state does not take some event.
    fn refuses(&self) -> bool {
        self.rules().any(|rule| matches!(rule.then, Then::Reject(_)))
    }

    /// The state's data before the event, as a value.
    fn old(&self) -> TokenStream {
        if self.types.borrowed.is_some() {
            quote! { *old }
        } else {
            quote! { old }
        }
    }

    /// Whether some rule moves to a state with `result`.
    fn reaches(&self, result: &Ident) -> bool {
        self.rules()
            .any(|rule| matches!(&rule.then, Then::Go(_, reason) | Then::Stay(reason) if reason == result))
    }

    /// The result block for `reason`, if it writes anything.
    fn writes(&self, reason: &Ident) -> Option<&Writes> {
        self.results
            .iter()
            .find(|outcome| outcome.name == *reason)
            .map(|outcome| &outcome.writes)
    }

    /// One state's arm.
    fn state(&self, state: &State) -> syn::Result<TokenStream> {
        let events = state
            .events
            .iter()
            .map(|on| self.on(state, on))
            .collect::<syn::Result<Vec<_>>>()?;
        let events = quote! { #(#events)* };

        let (ty, name) = (&self.types.state, &state.name);
        let pattern = match &state.data {
            None => quote! { #ty::#name },
            Some(_) if mentions(&events, OLD) => quote! { #ty::#name(old) },
            Some(_) => quote! { #ty::#name(_) },
        };
        // An event with no block is reported on the state.
        let event = Ident::new(EVENT, name.span());

        Ok(quote! { #pattern => match #event { #events }, })
    }

    /// One event's arm.
    fn on(&self, state: &State, on: &On) -> syn::Result<TokenStream> {
        let reads = |source| {
            on.rules
                .iter()
                .flat_map(|rule| &rule.conditions)
                .any(|condition| condition.source == source)
        };
        let read: Vec<Source> = [Source::Old, Source::Event]
            .into_iter()
            .filter(|source| reads(*source))
            .chain([Source::Facts])
            .collect();
        let rules = on
            .rules
            .iter()
            .map(|rule| {
                let pattern = self.pattern(state, on, rule, &read)?;
                let then = self.then(state, &rule.then)?;
                Ok(quote! { #pattern => #then, })
            })
            .collect::<syn::Result<Vec<_>>>()?;

        // Cases no rule covers are reported on the event.
        let matched = read.iter().map(|source| match source {
            Source::Facts => Ident::new("facts", on.event.span()),
            Source::Old => Ident::new(OLD, on.event.span()),
            Source::Event => Ident::new(EVENT, on.event.span()),
        });
        let body = match on.rules.as_slice() {
            [only] if only.conditions.is_empty() => self.then(state, &only.then)?,
            _ if read.len() == 1 => quote! { match #(#matched)* { #(#rules)* } },
            _ => quote! { match (#(#matched),*) { #(#rules)* } },
        };

        let (ty, name) = (&self.types.event, &on.event);
        let used = on
            .rules
            .iter()
            .filter_map(|rule| match &rule.then {
                Then::Go(_, reason) => self.writes(reason),
                Then::Stay(_) | Then::Reject(_) => None,
            })
            .any(Writes::read_event);
        let pattern = if used || reads(Source::Event) {
            quote! { #ty::#name(event) }
        } else {
            quote! { #ty::#name { .. } }
        };
        Ok(quote! { #pattern => #body, })
    }

    /// A rule's conditions as a pattern on what the event's rules read.
    fn pattern(&self, state: &State, on: &On, rule: &Rule, read: &[Source]) -> syn::Result<TokenStream> {
        let missing = |name: &Ident| Err(syn::Error::new(rule.start, format!("`{name}` carries no data")));
        let patterns = read
            .iter()
            .map(|source| match (source, &state.data, &on.data) {
                (Source::Facts, ..) => Ok(fields(&self.types.facts.to_token_stream(), rule, Source::Facts)),
                (Source::Old, Some(data), _) => Ok(fields(&data.to_token_stream(), rule, Source::Old)),
                (Source::Old, None, _) => missing(&state.name),
                (Source::Event, _, Some(data)) => variants(data, rule),
                (Source::Event, _, None) => Err(syn::Error::new(
                    on.event.span(),
                    format!("name the type its rules match: `on {}(SomeType):`", on.event),
                )),
            })
            .collect::<syn::Result<Vec<_>>>()?;

        if let [only] = patterns.as_slice() {
            return Ok(only.clone());
        }
        Ok(quote_spanned! {rule.start=> (#(#patterns),*) })
    }

    /// What a rule does: `(State, Reason)`, `Some` of it when other rules refuse, or `None`.
    fn then(&self, state: &State, then: &Then) -> syn::Result<TokenStream> {
        let (ty, reasons) = (&self.types.state, &self.types.reason);
        let (target, reason) = match then {
            Then::Reject(span) => return Ok(quote_spanned! {*span=> None }),
            Then::Stay(reason) => {
                if self.writes(reason).is_some() {
                    return Err(syn::Error::new(
                        reason.span(),
                        format!(
                            "`stay` changes nothing, but `{reason}` writes data; name the state: `{}, {reason}`",
                            state.name
                        ),
                    ));
                }
                (&state.name, reason)
            },
            Then::Go(target, reason) => (target, reason),
        };
        let Some(next) = self.states.iter().find(|known| known.name == *target) else {
            return Err(syn::Error::new(target.span(), "no `state` block has this name"));
        };

        let data = self.data(state, next, (target, reason))?;
        let carried = data.map(|data| quote! { (#data) });
        // A misspelled name is reported on the rule alone, not from the header down to it.
        let ty = Ident::new(&ty.to_string(), target.span());
        let reasons = Ident::new(&reasons.to_string(), reason.span());
        let moved = quote! { (#ty::#target #carried, #reasons::#reason) };
        if self.refuses() {
            return Ok(quote! { Some(#moved) });
        }
        Ok(moved)
    }

    /// The data `next` carries when `state` moves to it with `reason`.
    fn data(
        &self,
        state: &State,
        next: &State,
        (target, reason): (&Ident, &Ident),
    ) -> syn::Result<Option<TokenStream>> {
        let writes = self.writes(reason);
        let Some(data) = &next.data else {
            return match writes {
                None => Ok(None),
                Some(_) => Err(syn::Error::new(
                    target.span(),
                    format!("`{reason}` writes data, but `{target}` carries none"),
                )),
            };
        };
        let same = |held: &Path| held.to_token_stream().to_string() == data.to_token_stream().to_string();
        let keeps = state.data.as_ref().is_some_and(same);

        let old = self.old();
        let written = match writes {
            Some(Writes::Whole(value)) => value.to_token_stream(),
            Some(Writes::Fields(fields)) => {
                let lines = fields.iter().map(|(field, value)| quote! { #field: #value });
                let rest = keeps.then(|| quote! { , ..#old });
                // Fields a new record lacks are reported on the result the rule names.
                let data = respan(data.to_token_stream(), reason.span());
                quote! { #data { #(#lines),* #rest } }
            },
            None if keeps => old,
            None => {
                return Err(syn::Error::new(
                    reason.span(),
                    format!("`{target}` carries data; add `result {reason}:` to say what it holds"),
                ));
            },
        };
        if state.data.is_none() && mentions(&written, OLD) {
            return Err(syn::Error::new(
                reason.span(),
                format!("`{reason}` reads `old`, but `{}` carries no data", state.name),
            ));
        }
        Ok(Some(written))
    }
}

impl Writes {
    /// Whether some value reads the event's data.
    fn read_event(&self) -> bool {
        match self {
            Self::Whole(value) => mentions(&value.to_token_stream(), EVENT),
            Self::Fields(fields) => fields
                .iter()
                .any(|(_, value)| mentions(&value.to_token_stream(), EVENT)),
        }
    }
}

/// A struct pattern with the rule's conditions on `source`; `_` when it has none.
///
/// It spans the conditions, so rustc underlines the rule it can never reach.
fn fields(ty: &TokenStream, rule: &Rule, source: Source) -> TokenStream {
    let conditions: Vec<&Condition> = rule
        .conditions
        .iter()
        .filter(|condition| condition.source == source)
        .collect();
    let (Some(first), Some(last)) = (conditions.first(), conditions.last()) else {
        return quote_spanned! {rule.start=> _ };
    };

    let patterns = conditions.iter().map(|Condition { word, values, .. }| {
        let fact = word.as_ref().map(pascal_case);
        // Braces match a variant whether or not it carries data.
        let variants = values.iter().map(|value| quote! { #fact::#value { .. } });
        quote! { #word: #(#variants)|* }
    });
    let ty = respan(ty.clone(), first.word.as_ref().map_or(rule.start, Ident::span));
    let end = last.values.last().map_or(rule.start, Ident::span);
    let mut body = proc_macro2::Group::new(proc_macro2::Delimiter::Brace, quote! { #(#patterns,)* .. });
    body.set_span(end);

    quote! { #ty #body }
}

/// The event's variants a rule names; `_` when it names none.
///
/// # Errors
///
/// Two lists of variants: an event is one of them.
fn variants(ty: &Path, rule: &Rule) -> syn::Result<TokenStream> {
    let mut lists = rule
        .conditions
        .iter()
        .filter(|condition| condition.source == Source::Event);
    let Some(Condition { values, .. }) = lists.next() else {
        return Ok(quote_spanned! {rule.start=> _ });
    };
    if let Some(second) = lists.next().and_then(|condition| condition.values.first()) {
        return Err(syn::Error::new(
            second.span(),
            "the event has one value: join them with `|`",
        ));
    }

    let named = values.iter().map(|value| {
        let ty = respan(ty.to_token_stream(), value.span());
        quote! { #ty::#value { .. } }
    });
    Ok(quote! { #(#named)|* })
}

/// Whether the next word is a Rust variant, not a field: `Verified`, not `gossip`.
fn capitalized(input: ParseStream<'_>) -> bool {
    input
        .cursor()
        .ident()
        .is_some_and(|(ident, _)| ident.to_string().starts_with(char::is_uppercase))
}

/// Whether the next word is `word`.
fn at(input: ParseStream<'_>, word: &str) -> bool {
    input.cursor().ident().is_some_and(|(ident, _)| ident == word)
}

/// Whether `tokens` hold the identifier `name`, but not as a field: `event.at`, not `old.event`.
fn mentions(tokens: &TokenStream, name: &str) -> bool {
    let mut after_dot = false;
    for token in tokens.clone() {
        let found = match &token {
            proc_macro2::TokenTree::Ident(ident) => !after_dot && ident == name,
            proc_macro2::TokenTree::Group(group) => mentions(&group.stream(), name),
            proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => false,
        };
        if found {
            return true;
        }
        after_dot = matches!(&token, proc_macro2::TokenTree::Punct(punct) if punct.as_char() == '.');
    }

    false
}

/// `tokens` reported at `span`.
fn respan(tokens: TokenStream, span: Span) -> TokenStream {
    tokens
        .into_iter()
        .map(|mut token| {
            token.set_span(span);
            token
        })
        .collect()
}

/// `asks_for` to `AsksFor`, at the same place.
fn pascal_case(word: &Ident) -> Ident {
    let name: String = word
        .to_string()
        .split('_')
        .flat_map(|part| {
            let mut letters = part.chars();
            letters
                .next()
                .into_iter()
                .flat_map(char::to_uppercase)
                .chain(letters)
                .collect::<Vec<_>>()
        })
        .collect();

    Ident::new(&name, word.span())
}

#[cfg(test)]
mod tests {
    use proc_macro2::TokenStream;
    use quote::quote;

    use super::{Machine, expand};

    #[test]
    fn rules_lower_to_a_step() {
        let lowered = lower(quote! {
            fn step(&Name, Event, Facts) -> Reason;
            state Free:
                on Enroll => Held, Enrolled
                on Rotate => reject
            state Held(Record):
                on Enroll => stay, Taken
                on Rotate:
                    old.origin Seeded, asks_for SameKey | Previous => stay, KeyReused
                    otherwise => Held, Rotated
            result Enrolled:
                current = event.key
                previous = None
            result Rotated:
                current = event.key
                previous = Some(old.current)
        });
        let expected = quote! {
            #[allow(clippy::rest_pat_in_fully_bound_structs, reason = "the macro cannot see how many facts there are")]
            #[::machine::step]
            fn step(state: &Name, event: Event, facts: Facts) -> Option<(Name, Reason)> {
                match state {
                    Name::Free => match event {
                        Event::Enroll(event) => Some((Name::Held(Record { current: event.key, previous: None }),
                            Reason::Enrolled)),
                        Event::Rotate { .. } => None,
                    },
                    Name::Held(old) => match event {
                        Event::Enroll { .. } => Some((Name::Held(*old), Reason::Taken)),
                        Event::Rotate(event) => match (old, facts) {
                            (
                                Record { origin: Origin::Seeded { .. }, .. },
                                Facts { asks_for: AsksFor::SameKey { .. } | AsksFor::Previous { .. }, .. }
                            ) => Some((Name::Held(*old), Reason::KeyReused)),
                            (_, _) => Some((Name::Held(Record {
                                    current: event.key,
                                    previous: Some(old.current),
                                    ..*old
                                }),
                                Reason::Rotated)),
                        },
                    },
                }
            }
        };

        assert_eq!(
            lowered,
            Ok(expected.to_string()),
            "one nested match per state and event"
        );
    }

    #[test]
    fn a_rule_may_match_the_events_value() {
        let lowered = lower(quote! {
            fn step(Phase, Event, Facts) -> Reason;
            state Active | Lost:
                on Probe(Outcome):
                    gossip Refused => Active, Refused
                    TimedOut | Closed, edit Edited => Active, Unverified
                    otherwise => stay, Known
        });
        let rules = |state: TokenStream| {
            quote! {
                Phase::#state => match event {
                    Event::Probe(event) => match (event, facts) {
                        (_, Facts { gossip: Gossip::Refused { .. }, .. }) => (Phase::Active, Reason::Refused),
                        (
                            Outcome::TimedOut { .. } | Outcome::Closed { .. },
                            Facts { edit: Edit::Edited { .. }, .. }
                        ) => (Phase::Active, Reason::Unverified),
                        (_, _) => (Phase::#state, Reason::Known),
                    },
                },
            }
        };
        let (active, lost) = (rules(quote! { Active }), rules(quote! { Lost }));

        assert_eq!(
            lowered,
            Ok(quote! {
                #[allow(clippy::rest_pat_in_fully_bound_structs, reason = "the macro cannot see how many facts there are")]
                #[::machine::step]
                fn step(state: Phase, event: Event, facts: Facts) -> (Phase, Reason) {
                    match state { #active #lost }
                }
            }
            .to_string()),
            "both states get every rule, and `stay` means each its own"
        );
    }

    #[test]
    fn a_result_is_all_of_the_next_states_data() {
        let lowered = lower(quote! {
            fn step(Token, Event, Facts) -> Reason;
            state Live:
                on Redeem => Spent, Redeemed
            state Spent(Uuid):
                on Redeem => stay, Invalid
            result Redeemed = event
        });

        assert!(
            lowered.is_ok_and(|step| step.contains("Token :: Spent (event)")),
            "the event is the data"
        );
    }

    #[test]
    fn mistakes_name_the_rule() {
        let cases = [
            (
                quote! { state Free: on Enroll => Hold, Enrolled },
                "no `state` block has this name",
            ),
            (
                quote! { state Held(Record): on Rotate => stay, Rotated result Rotated: current = event.key },
                "`stay` changes nothing, but `Rotated` writes data; name the state: `Held, Rotated`",
            ),
            (
                quote! { state Free: on Enroll => Held, Enrolled state Held(Record): on Enroll => stay, Taken },
                "`Held` carries data; add `result Enrolled:` to say what it holds",
            ),
            (
                quote! { state Held(Record): on Delete => Free, Removed state Free: on Delete => stay, Absent
                result Removed: current = None },
                "`Removed` writes data, but `Free` carries none",
            ),
            (
                quote! { state Free: on Enroll => Held, Enrolled state Held(Record): on Enroll => stay, Taken
                result Enrolled: current = old.current },
                "`Enrolled` reads `old`, but `Free` carries no data",
            ),
            (
                quote! { state Free: on Enroll: old.origin Seeded => stay, Taken },
                "`Free` carries no data",
            ),
            (
                quote! { state Free: on Enroll => stay, Taken result Enrolled: current = None },
                "no rule has this result",
            ),
            (
                quote! { state Free: on Enroll => Free, Taken result Taken = event result Taken = event },
                "this result is declared twice",
            ),
            (
                quote! { state Free: on Enroll => stay },
                "a rule ends in `stay, Reason`, `State, Reason` or `reject`",
            ),
            (
                quote! { state Free: on Enroll: history => stay, Taken },
                "expected a value: `history SomeValue`",
            ),
            (
                quote! { state Free: on Probe: Verified => stay, Taken },
                "name the type its rules match: `on Probe(SomeType):`",
            ),
            (
                quote! { state Free: on Probe(Outcome): Verified, Closed => stay, Taken },
                "the event has one value: join them with `|`",
            ),
            (quote! { state Free: }, "unexpected end of input, expected `on Event:`"),
            (quote! { rule Free: }, "expected `state Name:` or `result Name:`"),
        ];
        for (rules, expected) in cases {
            let error = lower(quote! { fn step(Name, Event, Facts) -> Reason; #rules }).err();
            assert_eq!(error.as_deref(), Some(expected), "{rules}");
        }
    }

    #[test]
    fn a_machine_names_its_four_types() {
        assert_eq!(
            lower(quote! { fn step(Name, Event) -> Reason; }),
            Err("a machine is `fn step(State, Event, Facts) -> Reason;`".to_owned()),
            "the facts are missing"
        );
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// The step a machine lowers to, or its first error.
    fn lower(tokens: TokenStream) -> Result<String, String> {
        syn::parse2::<Machine>(tokens)
            .and_then(|machine| expand(&machine))
            .map(|step| step.to_string())
            .map_err(|error| error.to_string())
    }
}
