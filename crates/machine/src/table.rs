//! The step's rules as a table and a diagram, for documentation and snapshots.
//!
//! ```text
//! from           on          when             to       reason
//! Held           Rotate      key_seen: Used   Held     KeyUsed
//! Held, Frozen   Delete      otherwise        Free     Removed
//! ```

use proc_macro2::{Span, TokenStream};
use quote::{ToTokens as _, quote};
use syn::{Expr, ExprMatch, FnArg, Ident, ItemFn, Pat, ReturnType, Type, spanned::Spanned as _};

use crate::step::{accepted, parts, unblock};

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

/// One arrow of the diagram.
struct Edge {
    /// Source state.
    from: String,

    /// Next state.
    to: String,

    /// The condition, or empty.
    when: String,

    /// The events that take it, each once.
    on: Vec<String>,
}

/// `Row`, `table()` and `MERMAID` for `function`, whose body is `body`; compiled for tests only.
///
/// # Errors
///
/// A return type that is not `(State, Reason)`, in an `Option` or not.
pub(crate) fn expand(function: &ItemFn, body: &ExprMatch) -> syn::Result<TokenStream> {
    let reason = reason_type(&function.sig.output)?;
    let mut walker = Walker {
        params: params(function),
        rows: Vec::new(),
        edges: Vec::new(),
    };
    walker.walk(body, &[None, None, None, None])?;

    Ok(table(&function.vis, &reason, &walker.rows, &by_source(&walker.edges)))
}

/// `edges` grouped by source state, so that states sharing an arm draw as if each had its own.
fn by_source(edges: &[Edge]) -> Vec<&Edge> {
    let mut sources: Vec<&str> = Vec::new();
    for edge in edges {
        if !sources.contains(&edge.from.as_str()) {
            sources.push(&edge.from);
        }
    }

    sources
        .into_iter()
        .flat_map(|source| edges.iter().filter(move |edge| edge.from == source))
        .collect()
}

/// Parameter names by role: state, event, then optional facts; `None` for one the step ignores.
fn params(function: &ItemFn) -> Vec<Option<Ident>> {
    function
        .sig
        .inputs
        .iter()
        .map(|input| {
            let FnArg::Typed(typed) = input else {
                return None;
            };
            let Pat::Ident(name) = typed.pat.as_ref() else {
                return None;
            };

            Some(name.ident.clone())
        })
        .collect()
}

/// `Reason` in `(State, Reason)` or `Option<(State, Reason)>`.
fn reason_type(output: &ReturnType) -> syn::Result<Type> {
    let error = || {
        syn::Error::new(
            output.span(),
            "a step returns `(State, Reason)`, in an `Option` when it may refuse",
        )
    };
    let ReturnType::Type(_, ty) = output else {
        return Err(error());
    };

    let Type::Tuple(moved) = option(ty).unwrap_or(ty) else {
        return Err(error());
    };
    if moved.elems.len() != 2 {
        return Err(error());
    }

    moved.elems.last().cloned().ok_or_else(error)
}

/// `T` in `Option<T>`.
fn option(ty: &Type) -> Option<&Type> {
    let Type::Path(path) = ty else {
        return None;
    };
    let segment = path.path.segments.last().filter(|segment| segment.ident == "Option")?;
    let syn::PathArguments::AngleBracketed(args) = &segment.arguments else {
        return None;
    };
    let Some(syn::GenericArgument::Type(inner)) = args.args.first() else {
        return None;
    };

    Some(inner)
}

/// Walks nested matches, collecting rows.
struct Walker {
    /// Parameter names by role.
    params: Vec<Option<Ident>>,

    /// Rules in order, merged across states.
    rows: Vec<Row>,

    /// The diagram's arrows; events that differ in nothing else share one.
    edges: Vec<Edge>,
}

impl Walker {
    /// Collect the rows of `body` under `context`.
    fn walk(&mut self, body: &ExprMatch, context: &Context) -> syn::Result<()> {
        let roles = self.roles(&body.expr);
        for arm in &body.arms {
            let inner = bind(context, &roles, &arm.pat)?;
            self.arm(unblock(&arm.body), &inner)?;
        }

        Ok(())
    }

    /// The roles a scrutinee names; a name that is no parameter binds the state's data.
    fn roles(&self, scrutinee: &Expr) -> Vec<usize> {
        let elements: Vec<&Expr> = if let Expr::Tuple(tuple) = scrutinee {
            tuple.elems.iter().collect()
        } else {
            vec![scrutinee]
        };

        elements
            .into_iter()
            .map(|element| {
                self.params
                    .iter()
                    .position(|param| {
                        param
                            .as_ref()
                            .is_some_and(|param| matches!(element, Expr::Path(path) if path.path.is_ident(param)))
                    })
                    .unwrap_or(DATA)
            })
            .collect()
    }

    /// Collect one arm: nothing when it refuses the event.
    fn arm(&mut self, body: &Expr, context: &Context) -> syn::Result<()> {
        if let Expr::Match(nested) = body {
            return self.walk(nested, context);
        }
        let Some((target, reason)) = accepted(body).and_then(parts) else {
            return Ok(());
        };

        let (to, data) = next_state(target);
        let from = states(context);
        for state in &from {
            self.edge(state, context, &to);
        }
        self.push(Row {
            from,
            on: text(context.get(1)),
            when: conditions(context).unwrap_or_else(|| OTHERWISE.to_owned()),
            to,
            data,
            reason: reason.to_token_stream(),
        });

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
        let same = |edge: &&mut Edge| edge.from == state && edge.to == to && edge.when == when;
        let Some(edge) = self.edges.iter_mut().find(same) else {
            self.edges.push(Edge {
                from: state.to_owned(),
                to: to.to_owned(),
                when,
                on: vec![on],
            });
            return;
        };

        if !edge.on.contains(&on) {
            edge.on.push(on);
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

/// The variant a next state names, and the data it carries as written.
fn next_state(target: &Expr) -> (String, String) {
    let Expr::Call(call) = target else {
        return (variant(target), String::new());
    };
    let data: Vec<String> = call.args.iter().map(|arg| arg.to_token_stream().to_string()).collect();

    (variant(&call.func), data.join(", "))
}

/// The last segment of a path expression.
fn variant(expr: &Expr) -> String {
    let Expr::Path(path) = expr else {
        return String::new();
    };

    last_segment(&path.path)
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
        // `_` adds nothing to what an enclosing match said.
        if let Some(slot) = inner
            .get_mut(*role)
            .filter(|slot| slot.is_none() || !matches!(part, Pat::Wild(_)))
        {
            *slot = Some(part.clone());
        }
    }

    Ok(inner)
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
fn table(vis: &syn::Visibility, reason_type: &Type, rows: &[Row], edges: &[&Edge]) -> TokenStream {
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
    let arrows: Vec<String> = edges
        .iter()
        .map(|Edge { from, to, when, on }| format!("    {from} --> {to}: {}{when}\n", on.join(" or ")))
        .collect();
    let diagram = syn::LitStr::new(&format!("stateDiagram-v2\n{}", arrows.concat()), Span::call_site());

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
    fn a_rule_is_a_row() {
        let table = tabulated(quote! {
            fn step(name: &Name, event: Event, facts: Facts) -> Option<(Name, Reason)> {
                match name {
                    Free => None,
                    Held(_) | Frozen(_) => match (event, facts) {
                        (Rotate(_), Facts { key: Used, .. }) => Some((Free, Reason::KeyUsed)),
                        (Rotate(_), _) => Some((Free, Reason::Rotated)),
                    },
                }
            }
        });

        for row in [
            quote! { Row { from: &["Held", "Frozen"], on: "Rotate", when: "key: Used", to: "Free", data: "", reason: Reason::KeyUsed } },
            quote! { Row { from: &["Held", "Frozen"], on: "Rotate", when: "otherwise", to: "Free", data: "", reason: Reason::Rotated } },
        ] {
            assert!(table.contains(&row.to_string()), "{row} in {table}");
        }
    }

    #[test]
    fn events_that_do_the_same_share_an_arrow() {
        let table = tabulated(quote! {
            fn step(site: Site, event: Event) -> (Site, Reason) {
                match site {
                    Known => match event {
                        Probe(event) => match event {
                            TimedOut => (Lost, Reason::TimedOut),
                            Closed => (Lost, Reason::Closed),
                            _ => (Known, Reason::Verified),
                        },
                    },
                    Lost => (Lost, Reason::Lost),
                }
            }
        });

        assert!(
            table.contains("Known --> Lost: TimedOut or Closed\\n"),
            "one arrow, both events"
        );
        assert!(
            table.contains("Known --> Known: Probe\\n"),
            "`_` keeps the outer event's name"
        );
    }

    #[test]
    fn the_return_type_names_the_reason() {
        assert_eq!(
            tabulated(
                quote! { fn step(door: Door, push: Push) -> Door { match door { _ => (Open, Reason::Opened) } } }
            ),
            "a step returns `(State, Reason)`, in an `Option` when it may refuse"
        );
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// The table generated for `tokens`, or the error.
    fn tabulated(tokens: TokenStream) -> String {
        let function = syn::parse2::<syn::ItemFn>(tokens).unwrap_or_else(|_| std::process::abort());
        let [syn::Stmt::Expr(syn::Expr::Match(body), None)] = function.block.stmts.as_slice() else {
            std::process::abort()
        };

        expand(&function, body).map_or_else(|error| error.to_string(), |table| table.to_string())
    }
}
