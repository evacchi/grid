//! `#[step]`: refuses what would let a rule hide or do something.
//!
//! ```text
//! body    = match name | (name, ..) { pattern => arm, .. }       no guards
//! arm     = body | None | Some(move) | move
//! move    = (State, Reason::Variant) | (State(data, ..), Reason::Variant)
//! data    = paths, fields, literals, `*x`, constructors          no calls
//! ```

use proc_macro2::TokenStream;
use quote::{quote, quote_spanned};
use syn::{Expr, ExprCall, ExprMatch, ExprTuple, FnArg, ItemFn, Type, spanned::Spanned as _};

use crate::table;

/// Expand `#[step]` on `function`: the function itself, once checked, and its table.
///
/// # Errors
///
/// A body other than one `match`, a guard, or an arm that is not a move, `None` or a `match`.
pub(crate) fn expand(function: &ItemFn) -> syn::Result<TokenStream> {
    let [syn::Stmt::Expr(Expr::Match(body), None)] = function.block.stmts.as_slice() else {
        return Err(syn::Error::new(function.block.span(), "a step's body is one `match`"));
    };
    rules(body)?;
    let named = facts(function).map(named);
    let table = table::expand(function, body)?;

    Ok(quote! {
        #[deny(unreachable_patterns)]
        #function

        #named
        #table
    })
}

/// The type of the facts, when the step takes any.
fn facts(function: &ItemFn) -> Option<&Type> {
    let FnArg::Typed(facts) = function.sig.inputs.iter().nth(2)? else {
        return None;
    };

    Some(&facts.ty)
}

/// Fails the build when `facts` lack `#[derive(Facts)]`, saying to add it.
fn named(facts: &Type) -> TokenStream {
    quote_spanned! {facts.span()=>
        /// The facts derive `Facts`: each field is named after its type.
        const _: () = {
            /// What facts without the derive resolve to; the derive's own constant wins over it.
            #[expect(dead_code, reason = "used only when the facts lack the derive")]
            trait Underived {
                /// Fails the build with what to add.
                const NAMED_BY_TYPE: () =
                    panic!("add `#[derive(Facts)]` to the step's facts: each field is named after its type");
            }

            impl<Facts> Underived for Facts {}

            <#facts>::NAMED_BY_TYPE
        };
    }
}

/// Check a `match` and the ones nested in it.
fn rules(body: &ExprMatch) -> syn::Result<()> {
    scrutinee(&body.expr)?;
    for arm in &body.arms {
        if let Some((guard, _)) = &arm.guard {
            return Err(syn::Error::new(
                guard.span(),
                "no guards: they hide coverage from rustc; match a fact instead",
            ));
        }

        rule(unblock(&arm.body))?;
    }

    Ok(())
}

/// Check that a `match` is on names: a parameter, the state's data, or a tuple of them.
fn scrutinee(expr: &Expr) -> syn::Result<()> {
    let elements: Vec<&Expr> = if let Expr::Tuple(tuple) = expr {
        tuple.elems.iter().collect()
    } else {
        vec![expr]
    };
    for element in elements {
        if !matches!(element, Expr::Path(path) if path.path.get_ident().is_some()) {
            return Err(syn::Error::new(element.span(), "match on the step's parameters"));
        }
    }

    Ok(())
}

/// Check one arm's body.
fn rule(body: &Expr) -> syn::Result<()> {
    if let Expr::Match(nested) = body {
        return rules(nested);
    }
    if matches!(body, Expr::Path(path) if path.path.is_ident("None")) {
        return Ok(());
    }

    let Some((target, reason)) = accepted(body).and_then(parts) else {
        return Err(syn::Error::new(
            body.span(),
            "an arm is `(State, Reason::Why)`, `Some((State, Reason::Why))`, `None` or a nested `match`",
        ));
    };
    next_state(target)?;
    if !matches!(reason, Expr::Path(_)) {
        return Err(syn::Error::new(reason.span(), "a reason is `Reason::Variant`"));
    }

    Ok(())
}

/// The tuple in `Some((State, Reason))` or `(State, Reason)`.
pub(crate) fn accepted(body: &Expr) -> Option<&ExprTuple> {
    if let Expr::Tuple(tuple) = body {
        return Some(tuple);
    }

    let Expr::Call(call) = body else {
        return None;
    };
    let some = matches!(call.func.as_ref(), Expr::Path(function) if function.path.is_ident("Some"));
    match call.args.first() {
        Some(Expr::Tuple(tuple)) if some => Some(tuple),
        _ => None,
    }
}

/// The next state and the reason of a move.
pub(crate) fn parts(tuple: &ExprTuple) -> Option<(&Expr, &Expr)> {
    let mut elements = tuple.elems.iter();
    let (Some(target), Some(reason), None) = (elements.next(), elements.next(), elements.next()) else {
        return None;
    };

    Some((target, reason))
}

/// Check that a next state is a variant, whose data, if any, is pure.
fn next_state(target: &Expr) -> syn::Result<()> {
    if matches!(target, Expr::Path(_)) {
        return Ok(());
    }

    let Some(call) = constructed(target) else {
        return Err(syn::Error::new(
            target.span(),
            "the next state is a variant, or a variant with its data",
        ));
    };
    call.args.iter().try_for_each(pure)
}

/// Check that `expr` only reads and constructs.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "syn::Expr is non-exhaustive; every other expression is refused"
)]
fn pure(expr: &Expr) -> syn::Result<()> {
    match expr {
        Expr::Path(_) | Expr::Lit(_) => Ok(()),
        Expr::Field(field) => pure(&field.base),
        Expr::Paren(paren) => pure(&paren.expr),
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => pure(&unary.expr),
        Expr::Struct(literal) => literal
            .fields
            .iter()
            .map(|field| &field.expr)
            .chain(literal.rest.as_deref())
            .try_for_each(pure),
        Expr::Call(call) if constructed(expr).is_some() => call.args.iter().try_for_each(pure),
        other => Err(syn::Error::new(
            other.span(),
            "state data is built from the step's arguments: fields, literals and constructors, no calls",
        )),
    }
}

/// The call when `expr` is a tuple constructor's: its path ends in a capitalized segment.
fn constructed(expr: &Expr) -> Option<&ExprCall> {
    let Expr::Call(call) = expr else {
        return None;
    };
    let Expr::Path(function) = call.func.as_ref() else {
        return None;
    };
    let name = &function.path.segments.last()?.ident;

    name.to_string().starts_with(char::is_uppercase).then_some(call)
}

/// `{ expr }` to `expr`.
pub(crate) fn unblock(expr: &Expr) -> &Expr {
    let Expr::Block(block) = expr else {
        return expr;
    };
    let [syn::Stmt::Expr(inner, None)] = block.block.stmts.as_slice() else {
        return expr;
    };

    unblock(inner)
}

#[cfg(test)]
mod tests {
    use proc_macro2::TokenStream;
    use quote::quote;

    use super::expand;

    #[test]
    fn a_table_of_rules_is_left_as_written() {
        let step = quote! {
            fn step(name: &Name, event: Event, facts: Facts) -> Option<(Name, Reason)> {
                match name {
                    Free => None,
                    Held(record) => match (event, facts) {
                        (Rotate(_), Facts { key: Used, .. }) => Some((Held(*record), Reason::KeyUsed)),
                        (Rotate(key), _) => {
                            Some((Held(Record { current: key, previous: Some(record.current), ..*record }), Reason::Rotated))
                        },
                        (Seed, _) => match (record, facts) {
                            (Record { origin: Invite, .. }, _) => Some((Held(*record), Reason::NotReserved)),
                            (..) => Some((Free, Reason::Reset)),
                        },
                    },
                }
            }
        };

        let checked = quote! { #[deny(unreachable_patterns)] #step }.to_string();
        assert!(
            expanded(step).is_ok_and(|expanded| expanded.starts_with(&checked)),
            "a checked step keeps its rules"
        );
    }

    #[test]
    fn a_step_that_accepts_every_event_needs_no_option() {
        assert_eq!(refused(&quote! { _ => (Open, Reason::Opened) }), None);
    }

    #[test]
    fn what_hides_a_rule_is_refused() {
        let cases = [
            (
                quote! { Closed if push.is_hard() => (Open, Reason::Shoved) },
                "no guards: they hide coverage from rustc; match a fact instead",
            ),
            (
                quote! { Closed => match push.force() { _ => (Open, Reason::Shoved) } },
                "match on the step's parameters",
            ),
            (
                quote! { Closed => open_the_door() },
                "an arm is `(State, Reason::Why)`, `Some((State, Reason::Why))`, `None` or a nested `match`",
            ),
            (
                quote! { Closed => (next_door(), Reason::Opened) },
                "the next state is a variant, or a variant with its data",
            ),
            (
                quote! { Held(record) => (Held(record.rotated()), Reason::Rotated) },
                "state data is built from the step's arguments: fields, literals and constructors, no calls",
            ),
            (
                quote! { Closed => (Open, push.reason()) },
                "a reason is `Reason::Variant`",
            ),
        ];
        for (arm, expected) in cases {
            assert_eq!(refused(&arm).as_deref(), Some(expected), "{arm}");
        }
    }

    #[test]
    fn a_body_is_one_match() {
        let step = quote! {
            fn step(door: Door, push: Push) -> (Door, Reason) {
                log(push);
                match door { _ => (Open, Reason::Opened) }
            }
        };

        assert_eq!(expanded(step), Err("a step's body is one `match`".to_owned()));
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// Why `#[step]` refuses a step whose only rule is `arm`, if it does.
    fn refused(arm: &TokenStream) -> Option<String> {
        expanded(quote! {
            fn step(door: Door, push: Push) -> (Door, Reason) {
                match door { #arm }
            }
        })
        .err()
    }

    /// What `#[step]` makes of `tokens`.
    fn expanded(tokens: TokenStream) -> Result<String, String> {
        syn::parse2(tokens)
            .and_then(|function| expand(&function))
            .map(|step| step.to_string())
            .map_err(|error| error.to_string())
    }
}
