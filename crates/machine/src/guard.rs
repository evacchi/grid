//! Guards: `and` / `or` / `not` over boolean facts.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{
    Ident, parenthesized,
    parse::{Parse, ParseStream},
    token,
};

use crate::{check::fact_variant, spec::eat_word};

/// Binding strength of `or`, the loosest operator.
const LEVEL_OR: u8 = 1;

/// Binding strength of `and`.
const LEVEL_AND: u8 = 2;

/// Binding strength of `not` and of a bare fact.
const LEVEL_ATOM: u8 = 3;

/// A condition over facts, e.g. `declared and not has_gateway`.
#[derive(Clone)]
pub(crate) enum Guard {
    /// A fact by name.
    Fact(Ident),

    /// `not inner`.
    Not(Box<Self>),

    /// `left and right`.
    And(Box<Self>, Box<Self>),

    /// `left or right`.
    Or(Box<Self>, Box<Self>),
}

impl Guard {
    /// Append every fact this guard names to `names`.
    pub(crate) fn collect_facts<'guard>(&'guard self, names: &mut Vec<&'guard Ident>) {
        match self {
            Self::Fact(name) => names.push(name),
            Self::Not(inner) => inner.collect_facts(names),
            Self::And(left, right) | Self::Or(left, right) => {
                left.collect_facts(names);
                right.collect_facts(names);
            },
        }
    }

    /// Whether the guard holds when exactly the facts in `truths` are true.
    pub(crate) fn holds(&self, truths: &[&Ident]) -> bool {
        match self {
            Self::Fact(name) => truths.contains(&name),
            Self::Not(inner) => !inner.holds(truths),
            Self::And(left, right) => left.holds(truths) && right.holds(truths),
            Self::Or(left, right) => left.holds(truths) || right.holds(truths),
        }
    }

    /// The guard as written in a spec, parenthesized only where needed.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::Fact(name) => name.to_string(),
            Self::Not(inner) => format!("not {}", inner.text_at(LEVEL_ATOM)),
            Self::And(left, right) => format!("{} and {}", left.text_at(LEVEL_AND), right.text_at(LEVEL_AND)),
            Self::Or(left, right) => format!("{} or {}", left.text_at(LEVEL_OR), right.text_at(LEVEL_OR)),
        }
    }

    /// The guard as a Rust expression over the fields of `facts`.
    pub(crate) fn tokens(&self) -> TokenStream {
        match self {
            Self::Fact(name) => {
                let variant = fact_variant(name);
                quote! { facts.has(Fact::#variant) }
            },
            Self::Not(inner) => {
                let operand = inner.tokens_at(LEVEL_ATOM);
                quote! { !#operand }
            },
            Self::And(left, right) => {
                let (first, second) = (left.tokens_at(LEVEL_AND), right.tokens_at(LEVEL_AND));
                quote! { #first && #second }
            },
            Self::Or(left, right) => {
                let (first, second) = (left.tokens_at(LEVEL_OR), right.tokens_at(LEVEL_OR));
                quote! { #first || #second }
            },
        }
    }

    /// Binding strength of the outermost operator.
    const fn level(&self) -> u8 {
        match self {
            Self::Or(..) => LEVEL_OR,
            Self::And(..) => LEVEL_AND,
            Self::Fact(_) | Self::Not(_) => LEVEL_ATOM,
        }
    }

    /// [`Self::text`], parenthesized when it binds looser than `level`.
    fn text_at(&self, level: u8) -> String {
        if self.level() < level {
            return format!("({})", self.text());
        }

        self.text()
    }

    /// [`Self::tokens`], parenthesized when it binds looser than `level`.
    fn tokens_at(&self, level: u8) -> TokenStream {
        let tokens = self.tokens();
        if self.level() < level {
            return quote! { (#tokens) };
        }

        tokens
    }
}

impl Parse for Guard {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut left = parse_and(input)?;
        while eat_word(input, "or") {
            left = Self::Or(Box::new(left), Box::new(parse_and(input)?));
        }

        Ok(left)
    }
}

/// Parse `unary and unary ...`; `and` binds tighter than `or`.
fn parse_and(input: ParseStream<'_>) -> syn::Result<Guard> {
    let mut left = parse_unary(input)?;
    while eat_word(input, "and") {
        left = Guard::And(Box::new(left), Box::new(parse_unary(input)?));
    }

    Ok(left)
}

/// Parse `not unary`, a parenthesized guard, or a fact.
fn parse_unary(input: ParseStream<'_>) -> syn::Result<Guard> {
    if eat_word(input, "not") {
        return Ok(Guard::Not(Box::new(parse_unary(input)?)));
    }

    if input.peek(token::Paren) {
        let content;
        parenthesized!(content in input);
        let inner: Guard = content.parse()?;
        if !content.is_empty() {
            return Err(content.error("expected `and`, `or` or `)`"));
        }

        return Ok(inner);
    }

    input.parse().map(Guard::Fact)
}
