//! The spec as written: syntax tree and parser.
//!
//! ```text
//! state enum Phase;
//! facts { ready; }
//! events { tick; probe: Outcome; }
//! event Failed reason ProbeFailed: "probe failed";
//! events Bad = Failed | TimedOut;
//!
//! state Idle:
//!     on tick:
//!         when ready => Busy reason Started: "work began"
//!         otherwise  => Idle reason Waiting: "nothing to do"
//! ```

use syn::{
    Ident, LitStr, Path, Token, braced,
    parse::{Parse, ParseStream},
    token,
};

use crate::guard::Guard;

/// A whole `machine!` invocation.
#[derive(Default)]
pub(crate) struct Spec {
    /// `state enum Path;` lines; the checker wants exactly one.
    pub(crate) state_enums: Vec<Path>,

    /// Names in `facts { .. }`.
    pub(crate) facts: Vec<Ident>,

    /// Entries of `events { .. }`.
    pub(crate) kinds: Vec<Kind>,

    /// `event Name ..;` lines.
    pub(crate) events: Vec<EventDecl>,

    /// `events Name = A | B;` lines.
    pub(crate) sets: Vec<EventSet>,

    /// `state Name:` blocks.
    pub(crate) states: Vec<StateBlock>,
}

/// One entry of `events { .. }`: `reconcile;` or `probe: Outcome;`.
pub(crate) struct Kind {
    /// Lower-case kind name.
    pub(crate) name: Ident,

    /// The existing enum whose variants are this kind's events.
    pub(crate) payload: Option<Path>,
}

/// `event Name;` or `event Name reason Code: "message";`.
pub(crate) struct EventDecl {
    /// Variant of the payload enum.
    pub(crate) name: Ident,

    /// Reason for transitions that write none.
    pub(crate) reason: Option<Reason>,
}

/// `reason Code: "message"`.
#[derive(Clone)]
pub(crate) struct Reason {
    /// Machine-readable code.
    pub(crate) code: Ident,

    /// Human-readable message.
    pub(crate) message: LitStr,
}

/// `events Name = A | B;`.
pub(crate) struct EventSet {
    /// Set name, usable after `on`.
    pub(crate) name: Ident,

    /// Events or other sets.
    pub(crate) members: Vec<Ident>,
}

/// `state Name:` and its `on` blocks.
pub(crate) struct StateBlock {
    /// Variant of the state enum.
    pub(crate) name: Ident,

    /// One block per handled event or event set.
    pub(crate) blocks: Vec<OnBlock>,
}

/// `on Event:` and its rules; one cell of the state × event grid.
pub(crate) struct OnBlock {
    /// Event, event kind or event set.
    pub(crate) event: Ident,

    /// `when` lines in order, then at most one `otherwise`.
    pub(crate) rules: Vec<Rule>,
}

/// `when guard => Target ..` or `otherwise => Target ..`.
pub(crate) struct Rule {
    /// The `when` or `otherwise` word, kept for error spans.
    pub(crate) keyword: Ident,

    /// `None` for `otherwise`.
    pub(crate) guard: Option<Guard>,

    /// Next state.
    pub(crate) target: Ident,

    /// Reason written on the rule; absent, the event's applies.
    pub(crate) reason: Option<Reason>,
}

impl Parse for Spec {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut spec = Self::default();
        while !input.is_empty() {
            spec.parse_item(input)?;
        }

        Ok(spec)
    }
}

impl Spec {
    /// Parse one top-level item into its list.
    fn parse_item(&mut self, input: ParseStream<'_>) -> syn::Result<()> {
        if eat_word(input, "state") {
            if input.peek(Token![enum]) {
                input.parse::<Token![enum]>()?;
                self.state_enums.push(input.parse()?);
                input.parse::<Token![;]>()?;
                return Ok(());
            }

            self.states.push(input.parse()?);
            return Ok(());
        }

        if eat_word(input, "facts") {
            self.facts.extend(parse_block::<Ident>(input)?);
            return Ok(());
        }

        if eat_word(input, "events") {
            if input.peek(token::Brace) {
                self.kinds.extend(parse_block::<Kind>(input)?);
                return Ok(());
            }

            self.sets.push(input.parse()?);
            return Ok(());
        }

        if eat_word(input, "event") {
            self.events.push(input.parse()?);
            return Ok(());
        }

        Err(input.error("expected `state`, `facts`, `events` or `event`"))
    }
}

impl Parse for Kind {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let name = input.parse()?;
        let payload = if input.peek(Token![:]) {
            input.parse::<Token![:]>()?;
            Some(input.parse()?)
        } else {
            None
        };

        Ok(Self { name, payload })
    }
}

impl Parse for EventDecl {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let name = input.parse()?;
        let reason = parse_reason(input)?;
        input.parse::<Token![;]>()?;

        Ok(Self { name, reason })
    }
}

impl Parse for EventSet {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let name = input.parse()?;
        input.parse::<Token![=]>()?;

        let mut members = vec![input.parse()?];
        while input.peek(Token![|]) {
            input.parse::<Token![|]>()?;
            members.push(input.parse()?);
        }
        input.parse::<Token![;]>()?;

        Ok(Self { name, members })
    }
}

impl Parse for StateBlock {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let name = input.parse()?;
        input.parse::<Token![:]>()?;

        let mut blocks = Vec::new();
        while eat_word(input, "on") {
            blocks.push(input.parse()?);
        }

        Ok(Self { name, blocks })
    }
}

impl Parse for OnBlock {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let event = input.parse()?;
        input.parse::<Token![:]>()?;

        let mut rules: Vec<Rule> = Vec::new();
        while peek_word(input, "when") || peek_word(input, "otherwise") {
            let rule: Rule = input.parse()?;
            if rules.last().is_some_and(|last| last.guard.is_none()) {
                return Err(syn::Error::new(
                    rule.keyword.span(),
                    "`otherwise` closes the `on` block",
                ));
            }
            rules.push(rule);
        }

        if rules.is_empty() {
            return Err(input.error("expected `when` or `otherwise`"));
        }

        Ok(Self { event, rules })
    }
}

impl Parse for Rule {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let keyword: Ident = input.parse()?;
        let guard = if keyword == "when" { Some(input.parse()?) } else { None };
        input.parse::<Token![=>]>()?;
        let target = input.parse()?;
        let reason = parse_reason(input)?;

        Ok(Self {
            keyword,
            guard,
            target,
            reason,
        })
    }
}

/// Parse an optional `reason Code: "message"`.
fn parse_reason(input: ParseStream<'_>) -> syn::Result<Option<Reason>> {
    if !eat_word(input, "reason") {
        return Ok(None);
    }

    let code = input.parse()?;
    input.parse::<Token![:]>()?;
    let message = input.parse()?;

    Ok(Some(Reason { code, message }))
}

/// Parse `{ entry; entry; }`.
fn parse_block<Entry: Parse>(input: ParseStream<'_>) -> syn::Result<Vec<Entry>> {
    let content;
    braced!(content in input);

    let mut entries = Vec::new();
    while !content.is_empty() {
        entries.push(content.parse()?);
        content.parse::<Token![;]>()?;
    }

    Ok(entries)
}

/// Whether the next token is the identifier `word`.
fn peek_word(input: ParseStream<'_>, word: &str) -> bool {
    input.fork().parse::<Ident>().is_ok_and(|ident| ident == word)
}

/// Consume the identifier `word` if it is next.
pub(crate) fn eat_word(input: ParseStream<'_>, word: &str) -> bool {
    peek_word(input, word) && input.parse::<Ident>().is_ok()
}
