//! `#[step]`: a transition function written as plain Rust matches.
//!
//! The function takes the state, the event and, optionally, the facts, and its
//! body is one `match`. Every arm ends in `to(State, reason)`, `reject()` or a
//! nested `match` on another parameter:
//!
//! ```text
//! match phase {                                   one block per state
//!     Pending => match (event, facts) {           one row per arm, first match wins
//!         (Reconcile, Facts { gateway: Known, .. }) => to(Connecting, Reason::Known),
//!         (Reconcile, _) => to(Pending, Reason::Waiting),
//!         (Probe(_), _) => reject(),
//!     },
//! }
//! ```
//!
//! No guards and no other calls: rustc's exhaustiveness checks the coverage
//! of every fact, `unreachable_patterns` catches a shadowed arm, and the step
//! cannot reach outside its arguments.
//!
//! A state may carry data. The arm binds it and builds the next state's from
//! the step's arguments alone:
//!
//! ```text
//! Held(record) => match event {
//!     Rotate(key) => to(Held(Record { current: key, previous: Some(record.current) }), Reason::Rotated),
//!     Freeze => to(Frozen(*record), Reason::Forked),
//! }
//! ```
//!
//! A nested `match` may also name that binding, so a rule can read the data:
//!
//! ```text
//! Seed(seed) => match (record, facts) {
//!     (Record { origin: Invite, .. }, _) => to(Held(*record), Reason::NotReserved),
//!     (_, Facts { age: Older, .. }) => to(Held(*record), Reason::SeedOlder),
//! }
//! ```

use proc_macro2::{Span, TokenStream};
use quote::{ToTokens as _, quote, quote_spanned};
use syn::{
    Arm, Expr, FnArg, GenericArgument, Ident, ItemFn, Pat, PathArguments, ReturnType, Type, spanned::Spanned as _,
};

/// The parameters a step takes, in order.
const ROLES: [&str; 3] = ["state", "event", "facts"];

/// Row text for a parameter an arm does not constrain.
const ANY: &str = "any";

/// Row text for facts an arm does not constrain.
const OTHERWISE: &str = "otherwise";

/// The slot of [`Context`] for a binding of the state's data.
const DATA: usize = 3;

/// The patterns an arm's enclosing matches put on each parameter, then on the state's data.
type Context = [Option<Pat>; 4];

/// One rule as the table shows it.
struct Row {
    /// Source states.
    from: Vec<String>,

    /// Event pattern.
    on: String,

    /// Facts pattern, or `otherwise`.
    when: String,

    /// Next state.
    to: String,

    /// The data the next state carries, as written; empty when it carries none.
    data: String,

    /// The reason expression, evaluated by the generated `table()`.
    reason: TokenStream,
}

/// Expand `#[step]` on `function`.
///
/// # Errors
///
/// A signature other than `(state, event[, facts]) -> Option<Transition<State, Reason>>`,
/// a body other than one `match`, a guard, or an arm that is not `to`, `reject` or `match`.
pub(crate) fn expand(function: &ItemFn) -> syn::Result<TokenStream> {
    let params = params(function)?;
    let reason_type = reason_type(&function.sig.output)?;
    let body = single_match(function)?;

    let mut walker = Walker {
        params: &params,
        rows: Vec::new(),
        edges: Vec::new(),
        rejects: false,
    };
    walker.walk(body, &[None, None, None, None])?;

    let vis = &function.vis;
    let reject = walker.rejects.then(|| {
        quote! {
            /// No transition: the state does not accept the event.
            fn reject<State, Reason>() -> Option<Transition<State, Reason>> {
                None
            }
        }
    });
    let table = table(vis, &reason_type, &walker.rows, &walker.edges);
    let named = facts_type(function).map(|facts| {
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
    });

    Ok(quote! {
        #[deny(unreachable_patterns)]
        #function

        /// The state a step moves to and why.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #vis struct Transition<State, Reason> {
            /// Next state.
            #vis state: State,
            /// Why.
            #vis reason: Reason,
        }

        /// Move to `state` for `reason`.
        fn to<State, Reason>(state: State, reason: Reason) -> Option<Transition<State, Reason>> {
            Some(Transition { state, reason })
        }

        #reject
        #named
        #table
    })
}

/// Parameter names by role: state, event, then optional facts.
fn params(function: &ItemFn) -> syn::Result<Vec<Ident>> {
    let inputs = &function.sig.inputs;
    if !(2..=ROLES.len()).contains(&inputs.len()) {
        return Err(syn::Error::new(
            function.sig.span(),
            "a step takes (state, event) or (state, event, facts)",
        ));
    }

    inputs
        .iter()
        .map(|input| {
            let FnArg::Typed(typed) = input else {
                return Err(syn::Error::new(input.span(), "a step is a free function"));
            };
            let Pat::Ident(ident) = typed.pat.as_ref() else {
                return Err(syn::Error::new(typed.pat.span(), "name each parameter"));
            };
            Ok(ident.ident.clone())
        })
        .collect()
}

/// The type of the facts parameter, when the step takes one.
fn facts_type(function: &ItemFn) -> Option<&Type> {
    let FnArg::Typed(facts) = function.sig.inputs.iter().nth(2)? else {
        return None;
    };

    Some(facts.ty.as_ref())
}

/// `Reason` in `Option<Transition<State, Reason>>`.
fn reason_type(output: &ReturnType) -> syn::Result<Type> {
    let error = || syn::Error::new(output.span(), "a step returns `Option<Transition<State, Reason>>`");
    let ReturnType::Type(_, ty) = output else {
        return Err(error());
    };

    let option = generic_args(ty, "Option").ok_or_else(error)?;
    let Some(GenericArgument::Type(transition)) = option.first() else {
        return Err(error());
    };
    let args = generic_args(transition, "Transition").ok_or_else(error)?;
    match args.get(1) {
        Some(GenericArgument::Type(reason)) if args.len() == 2 => Ok(reason.clone()),
        _ => Err(error()),
    }
}

/// The generic arguments of `ty` when its last path segment is `name`.
fn generic_args(ty: &Type, name: &str) -> Option<Vec<GenericArgument>> {
    let Type::Path(path) = ty else {
        return None;
    };
    let segment = path.path.segments.last().filter(|segment| segment.ident == name)?;
    let PathArguments::AngleBracketed(args) = &segment.arguments else {
        return None;
    };

    Some(args.args.iter().cloned().collect())
}

/// The body's only expression, which must be a `match`.
fn single_match(function: &ItemFn) -> syn::Result<&syn::ExprMatch> {
    let error = || syn::Error::new(function.block.span(), "a step's body is one `match`");
    let [syn::Stmt::Expr(Expr::Match(body), None)] = function.block.stmts.as_slice() else {
        return Err(error());
    };

    Ok(body)
}

/// Walks nested matches, collecting rows.
struct Walker<'step> {
    /// Parameter names by role.
    params: &'step [Ident],

    /// Rules in order, merged across states.
    rows: Vec<Row>,

    /// Mermaid edges, deduplicated.
    edges: Vec<String>,

    /// Whether some arm rejects.
    rejects: bool,
}

impl Walker<'_> {
    /// Collect the rows of `expr` under `context`.
    fn walk(&mut self, expr: &syn::ExprMatch, context: &Context) -> syn::Result<()> {
        let roles = self.scrutinee(&expr.expr)?;
        for arm in &expr.arms {
            if let Some((if_token, _)) = &arm.guard {
                return Err(syn::Error::new(
                    if_token.span(),
                    "no guards: they hide coverage from rustc; match a fact instead",
                ));
            }

            let inner = bind(context, &roles, &arm.pat)?;
            self.arm(arm, &inner)?;
        }

        Ok(())
    }

    /// The roles a scrutinee names: one parameter or state-data binding, or a tuple of them.
    fn scrutinee(&self, expr: &Expr) -> syn::Result<Vec<usize>> {
        let elements: Vec<&Expr> = if let Expr::Tuple(tuple) = expr {
            tuple.elems.iter().collect()
        } else {
            vec![expr]
        };

        elements
            .into_iter()
            .map(|element| {
                let Expr::Path(path) = element else {
                    return Err(syn::Error::new(element.span(), "match on the step's parameters"));
                };
                self.params
                    .iter()
                    .position(|param| path.path.is_ident(param))
                    .or_else(|| path.path.get_ident().map(|_binding| DATA))
                    .ok_or_else(|| syn::Error::new(element.span(), "match on the step's parameters"))
            })
            .collect()
    }

    /// One arm: a nested `match`, `reject()`, or `to(State, reason)`.
    fn arm(&mut self, arm: &Arm, context: &Context) -> syn::Result<()> {
        let body = unblock(&arm.body);
        if let Expr::Match(nested) = body {
            return self.walk(nested, context);
        }

        let error = || {
            syn::Error::new(
                body.span(),
                "an arm is `to(State, reason)`, `reject()` or a nested `match`",
            )
        };
        let Expr::Call(call) = body else {
            return Err(error());
        };
        let Expr::Path(function) = call.func.as_ref() else {
            return Err(error());
        };

        if function.path.is_ident("reject") && call.args.is_empty() {
            self.rejects = true;
            return Ok(());
        }

        let (Some(target), Some(written), 2) = (call.args.first(), call.args.get(1), call.args.len()) else {
            return Err(error());
        };
        if !function.path.is_ident("to") {
            return Err(error());
        }
        let (to, data) = next_state(target)?;
        let from = states(context);
        for state in &from {
            self.edge(state, context, &to);
        }
        for (on, reason) in reasons(context, written)? {
            self.push(Row {
                from: from.clone(),
                on,
                when: conditions(context).unwrap_or_else(|| OTHERWISE.to_owned()),
                to: to.clone(),
                data: data.clone(),
                reason,
            });
        }

        Ok(())
    }

    /// Add `row`, or its source state to an identical row.
    fn push(&mut self, row: Row) {
        let key = |rule: &Row| {
            (
                rule.on.clone(),
                rule.when.clone(),
                rule.to.clone(),
                rule.data.clone(),
                rule.reason.to_string(),
            )
        };
        let wanted = key(&row);
        match self.rows.iter_mut().find(|seen| key(seen) == wanted) {
            Some(seen) => seen.from.extend(row.from),
            None => self.rows.push(row),
        }
    }

    /// Add the Mermaid edge for an arm from `state`.
    fn edge(&mut self, state: &str, context: &Context, to: &str) {
        let on = text(context.get(1));
        let when = conditions(context).map_or_else(String::new, |when| format!(" when {when}"));
        let line = format!("    {state} --> {to}: {on}{when}");
        if !self.edges.contains(&line) {
            self.edges.push(line);
        }
    }
}

/// What an arm requires of the state's data and the facts; `None` when it constrains neither.
fn conditions(context: &Context) -> Option<String> {
    let parts: Vec<String> = [context.get(DATA), context.get(2)]
        .into_iter()
        .flatten()
        .filter_map(|slot| slot.as_ref().and_then(pattern_text))
        .collect();

    (!parts.is_empty()).then(|| parts.join(", "))
}

/// The variant a `to` call names, and the data it carries as written.
///
/// # Errors
///
/// A target that is not `Variant` or `Variant(data, ..)`, or data that is not pure.
fn next_state(target: &Expr) -> syn::Result<(String, String)> {
    let error = || syn::Error::new(target.span(), "the next state is a variant, or a variant with its data");
    if let Expr::Path(variant) = target {
        return Ok((last_segment(&variant.path), String::new()));
    }

    let Expr::Call(call) = target else {
        return Err(error());
    };
    let Expr::Path(variant) = call.func.as_ref() else {
        return Err(error());
    };

    let mut data = Vec::new();
    for arg in &call.args {
        pure(arg)?;
        data.push(arg.to_token_stream().to_string());
    }

    Ok((last_segment(&variant.path), data.join(", ")))
}

/// Check `expr` only reads and constructs: paths, fields, literals, `*x`, struct
/// literals and tuple constructors.
///
/// # Errors
///
/// Any other expression, e.g. a function or method call.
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
        Expr::Call(call) if constructs(&call.func) => call.args.iter().try_for_each(pure),
        other => Err(syn::Error::new(
            other.span(),
            "state data is built from the step's arguments: fields, literals and constructors, no calls",
        )),
    }
}

/// Whether `function` names a tuple constructor: a path ending in a capitalized segment.
fn constructs(function: &Expr) -> bool {
    let Expr::Path(path) = function else {
        return false;
    };

    last_segment(&path.path).starts_with(char::is_uppercase)
}

/// `{ expr }` to `expr`.
fn unblock(expr: &Expr) -> &Expr {
    let Expr::Block(block) = expr else {
        return expr;
    };
    let [syn::Stmt::Expr(inner, None)] = block.block.stmts.as_slice() else {
        return expr;
    };

    unblock(inner)
}

/// `context` with `pat` bound to the roles a scrutinee names.
fn bind(context: &Context, roles: &[usize], pat: &Pat) -> syn::Result<Context> {
    let mut inner = context.clone();
    let parts: Vec<&Pat> = match (roles.len(), pat) {
        (1, single) => vec![single],
        (_, Pat::Tuple(tuple)) if tuple.elems.len() == roles.len() => tuple.elems.iter().collect(),
        (_, Pat::Wild(_)) => return Ok(inner),
        // rustfmt writes an all-wildcard tuple as `(..)`.
        (_, Pat::Tuple(tuple)) if matches!(tuple.elems.first(), Some(Pat::Rest(_))) && tuple.elems.len() == 1 => {
            return Ok(inner);
        },
        (_, other) => return Err(syn::Error::new(other.span(), "match each scrutinee element")),
    };

    for (role, part) in roles.iter().zip(parts) {
        if let Some(slot) = inner.get_mut(*role) {
            *slot = Some(part.clone());
        }
    }

    Ok(inner)
}

/// `(on, reason)` pairs for a `to` call's reason.
///
/// `Reason::X` gives one pair. `outcome.reason()` names a binding in the event
/// pattern, `outcome @ (A | B)`, and gives one pair per listed alternative.
fn reasons(context: &Context, reason: &Expr) -> syn::Result<Vec<(String, TokenStream)>> {
    if let Expr::Path(_) = reason {
        return Ok(vec![(text(context.get(1)), reason.to_token_stream())]);
    }

    let error = || syn::Error::new(reason.span(), "a reason is `Reason::Variant` or `binding.reason()`");
    let Expr::MethodCall(call) = reason else {
        return Err(error());
    };
    let Expr::Path(receiver) = call.receiver.as_ref() else {
        return Err(error());
    };
    let Some(binding) = receiver
        .path
        .get_ident()
        .filter(|_| call.method == "reason" && call.args.is_empty())
    else {
        return Err(error());
    };

    let event = context.get(1).and_then(Option::as_ref);
    let Some(bound) = event.and_then(|pat| find_binding(pat, binding)) else {
        return Err(syn::Error::new(
            binding.span(),
            format!("bind `{binding} @ (A | B)` in the event pattern, listing each event"),
        ));
    };

    alternatives(bound)
        .into_iter()
        .map(|alternative| {
            let Pat::Path(path) = alternative else {
                return Err(syn::Error::new(alternative.span(), "list each event by name"));
            };
            let method = &call.method;
            Ok((last_segment(&path.path), quote! { #path.#method() }))
        })
        .collect()
}

/// The subpattern `name @ sub` binds, anywhere in `pat`.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "syn::Pat is non-exhaustive; the other patterns bind nothing"
)]
fn find_binding<'pat>(pat: &'pat Pat, name: &Ident) -> Option<&'pat Pat> {
    match pat {
        Pat::Ident(ident) if ident.ident == *name => ident.subpat.as_ref().map(|(_, sub)| sub.as_ref()),
        Pat::Ident(ident) => ident.subpat.as_ref().and_then(|(_, sub)| find_binding(sub, name)),
        Pat::TupleStruct(tuple) => tuple.elems.iter().find_map(|elem| find_binding(elem, name)),
        Pat::Tuple(tuple) => tuple.elems.iter().find_map(|elem| find_binding(elem, name)),
        Pat::Paren(paren) => find_binding(&paren.pat, name),
        Pat::Reference(reference) => find_binding(&reference.pat, name),
        _ => None,
    }
}

/// The alternatives of an or-pattern; a single pattern is its own alternative.
///
/// A bare identifier is an imported variant, so it reads as a path.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "syn::Pat is non-exhaustive; any other pattern is one alternative"
)]
fn alternatives(pat: &Pat) -> Vec<Pat> {
    match pat {
        Pat::Or(or) => or.cases.iter().flat_map(alternatives).collect(),
        Pat::Paren(paren) => alternatives(&paren.pat),
        Pat::Ident(ident) if ident.subpat.is_none() => vec![Pat::Path(syn::PatPath {
            attrs: Vec::new(),
            qself: None,
            path: syn::Path::from(ident.ident.clone()),
        })],
        other => vec![other.clone()],
    }
}

/// The source states of an arm, one per alternative of the state pattern.
fn states(context: &Context) -> Vec<String> {
    let Some(pat) = context.first().and_then(Option::as_ref) else {
        return vec![ANY.to_owned()];
    };

    alternatives(pat)
        .iter()
        .map(|alternative| pattern_text(alternative).unwrap_or_else(|| ANY.to_owned()))
        .collect()
}

/// Row text for a role's pattern; [`ANY`] when unconstrained.
fn text(slot: Option<&Option<Pat>>) -> String {
    slot.and_then(Option::as_ref)
        .and_then(pattern_text)
        .unwrap_or_else(|| ANY.to_owned())
}

/// A pattern as table text; `None` when it matches anything.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "syn::Pat is non-exhaustive; other patterns print as written"
)]
fn pattern_text(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Wild(_) | Pat::Rest(_) => None,
        Pat::Ident(ident) => match &ident.subpat {
            Some((_, sub)) => pattern_text(sub),
            // A lowercase name binds; it constrains nothing.
            None => Some(ident.ident.to_string()).filter(|name| name.starts_with(char::is_uppercase)),
        },
        Pat::Path(path) => Some(last_segment(&path.path)),
        Pat::Paren(paren) => pattern_text(&paren.pat),
        Pat::Reference(reference) => pattern_text(&reference.pat),
        Pat::Or(or) => {
            let cases: Option<Vec<String>> = or.cases.iter().map(pattern_text).collect();
            cases.map(|cases| cases.join(" or "))
        },
        Pat::TupleStruct(tuple) => {
            let inner: Vec<String> = tuple.elems.iter().filter_map(pattern_text).collect();
            if inner.is_empty() {
                return Some(last_segment(&tuple.path));
            }
            Some(inner.join(", "))
        },
        Pat::Struct(fields) => {
            let named: Vec<String> = fields
                .fields
                .iter()
                .filter_map(|field| {
                    let value = pattern_text(&field.pat)?;
                    Some(format!("{}: {value}", field.member.to_token_stream()))
                })
                .collect();
            if named.is_empty() {
                // `Token::Spent { .. }` names a variant; `Facts { .. }` constrains nothing.
                return (fields.path.segments.len() > 1).then(|| last_segment(&fields.path));
            }
            Some(named.join(", "))
        },
        other => Some(other.to_token_stream().to_string()),
    }
}

/// The last segment of a path, e.g. `Phase::Active` to `Active`.
fn last_segment(path: &syn::Path) -> String {
    path.segments
        .last()
        .map_or_else(String::new, |segment| segment.ident.to_string())
}

/// `Row`, `table()` and `MERMAID`, compiled for tests only.
fn table(vis: &syn::Visibility, reason_type: &Type, rows: &[Row], edges: &[String]) -> TokenStream {
    let entries = rows.iter().map(|row| {
        let Row {
            from,
            on,
            when,
            to,
            data,
            reason,
        } = row;
        quote! {
            Row { from: &[#(#from),*], on: #on, when: #when, to: #to, data: #data, reason: #reason }
        }
    });
    let mut diagram = String::from("stateDiagram-v2\n");
    for edge in edges {
        diagram.push_str(edge);
        diagram.push('\n');
    }
    let diagram = syn::LitStr::new(&diagram, Span::call_site());

    quote! {
        /// One rule of the step, for documentation and snapshots.
        #[cfg(test)]
        #[derive(Debug)]
        #vis struct Row {
            /// Source states.
            #vis from: &'static [&'static str],
            /// Event pattern.
            #vis on: &'static str,
            /// Facts pattern, or `otherwise`.
            #vis when: &'static str,
            /// Next state.
            #vis to: &'static str,
            /// The data the next state carries, as written; empty when it carries none.
            #vis data: &'static str,
            /// Reason.
            #vis reason: #reason_type,
        }

        /// Every rule in order; identical rules of different states share a row.
        #[cfg(test)]
        #vis fn table() -> Vec<Row> {
            vec![#(#entries),*]
        }

        /// The step as a Mermaid state diagram.
        #[cfg(test)]
        #vis const MERMAID: &str = #diagram;
    }
}

#[cfg(test)]
mod tests {
    use proc_macro2::TokenStream;
    use quote::quote;

    use super::expand;

    #[test]
    fn a_plain_step_expands() {
        let error = error(quote! {
            fn step(door: &Door, push: Push, facts: Facts) -> Option<Transition<Door, Reason>> {
                match door {
                    Closed => match (push, facts) {
                        (Hard, Facts { lock: Locked, .. }) => to(Closed, Reason::Locked),
                        (outcome @ (Hard | Soft), _) => to(Open, outcome.reason()),
                    },
                    Open => reject(),
                }
            }
        });

        assert_eq!(error, None, "a step in the subset expands");
    }

    #[test]
    fn a_state_may_carry_data() {
        let error = error(quote! {
            fn step(name: &Name, event: Event) -> Option<Transition<Name, Reason>> {
                match name {
                    Free => reject(),
                    Held(record) => match event {
                        Rotate(key) => to(
                            Held(Record { current: key, previous: Some(record.current), ..*record }),
                            Reason::Rotated,
                        ),
                        Freeze => to(Frozen(*record), Reason::Forked),
                    },
                    Frozen(_) => reject(),
                }
            }
        });

        assert_eq!(error, None, "data built from the arguments expands");
    }

    #[test]
    fn a_rule_may_read_the_state_data() {
        let error = error(quote! {
            fn step(name: &Name, event: Event, facts: Facts) -> Option<Transition<Name, Reason>> {
                match name {
                    Held(record) => match event {
                        Seed => match (record, facts) {
                            (Record { origin: Invite, .. }, _) => to(Held(*record), Reason::NotReserved),
                            (_, Facts { age: Older, .. }) => to(Held(*record), Reason::SeedOlder),
                            (..) => to(Frozen(*record), Reason::Reset),
                        },
                    },
                    _ => reject(),
                }
            }
        });

        assert_eq!(error, None, "a nested match names the state's binding");
    }

    #[test]
    fn state_data_cannot_call_out() {
        let error = error(quote! {
            fn step(name: &Name, event: Event) -> Option<Transition<Name, Reason>> {
                match name {
                    Held(record) => to(Held(record.rotated()), Reason::Rotated),
                    _ => reject(),
                }
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("state data is built from the step's arguments: fields, literals and constructors, no calls"),
            "a call hides what the data becomes"
        );
    }

    #[test]
    fn guards_are_rejected() {
        let error = error(quote! {
            fn step(door: &Door, push: Push) -> Option<Transition<Door, Reason>> {
                match door {
                    Closed if push.is_hard() => to(Open, Reason::Shoved),
                    _ => reject(),
                }
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("no guards: they hide coverage from rustc; match a fact instead"),
            "a guard hides coverage"
        );
    }

    #[test]
    fn other_calls_are_rejected() {
        let error = error(quote! {
            fn step(door: &Door, push: Push) -> Option<Transition<Door, Reason>> {
                match door {
                    Closed => open_the_door(),
                    _ => reject(),
                }
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("an arm is `to(State, reason)`, `reject()` or a nested `match`"),
            "an arm cannot call out"
        );
    }

    #[test]
    fn an_event_reason_lists_its_events() {
        let error = error(quote! {
            fn step(door: &Door, push: Push) -> Option<Transition<Door, Reason>> {
                match (door, push) {
                    (Closed, outcome) => to(Open, outcome.reason()),
                    _ => reject(),
                }
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("bind `outcome @ (A | B)` in the event pattern, listing each event"),
            "the table needs each event by name"
        );
    }

    #[test]
    fn the_return_type_names_the_reason() {
        let error = error(quote! {
            fn step(door: &Door, push: Push) -> Door {
                match door {
                    _ => reject(),
                }
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("a step returns `Option<Transition<State, Reason>>`"),
            "the table needs the reason type"
        );
    }

    #[test]
    fn a_match_on_something_else_is_rejected() {
        let error = error(quote! {
            fn step(door: &Door, push: Push) -> Option<Transition<Door, Reason>> {
                match door.hinge() {
                    _ => reject(),
                }
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("match on the step's parameters"),
            "only parameters are matched"
        );
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// The first error `#[step]` reports on `tokens`, if any.
    fn error(tokens: TokenStream) -> Option<String> {
        let function = syn::parse2(tokens).unwrap_or_else(|_| std::process::abort());
        expand(&function).err().map(|error| error.to_string())
    }
}
