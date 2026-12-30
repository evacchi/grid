//! `#[derive(Reason)]`: a status code per variant, and optionally its message.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{Attribute, Data, DeriveInput, Fields, Ident, LitStr};

/// Expand `#[derive(Reason)]` on a fieldless enum.
///
/// # Errors
///
/// A non-enum, a variant with fields, or messages on only some variants.
pub(crate) fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let Data::Enum(data) = &input.data else {
        return Err(syn::Error::new(input.ident.span(), "`Reason` derives on an enum"));
    };

    let mut codes: Vec<(LitStr, Vec<Ident>)> = Vec::new();
    let mut messages = Vec::new();
    let mut silent = None;
    for variant in &data.variants {
        if !matches!(variant.fields, Fields::Unit) {
            return Err(syn::Error::new(variant.ident.span(), "a reason variant has no fields"));
        }

        let (code, message) = attribute(&variant.attrs)?;
        let code = code.unwrap_or_else(|| LitStr::new(&variant.ident.to_string(), variant.ident.span()));
        match codes.iter_mut().find(|(seen, _)| seen.value() == code.value()) {
            Some((_, variants)) => variants.push(variant.ident.clone()),
            None => codes.push((code, vec![variant.ident.clone()])),
        }
        match message {
            Some(message) => messages.push((variant.ident.clone(), message)),
            None => silent = Some(variant.ident.clone()),
        }
    }

    // A machine whose reasons reach users has them all; the others need none.
    if let (Some(silent), false) = (silent, messages.is_empty()) {
        return Err(syn::Error::new(
            silent.span(),
            "missing `#[reason(message = \"..\")]`: other reasons have one",
        ));
    }

    let name = &input.ident;
    let vis = &input.vis;
    let code_arms = codes
        .iter()
        .map(|(code, variants)| quote! { #(Self::#variants)|* => #code, });
    let message = message(vis, &messages);

    Ok(quote! {
        impl #name {
            /// The machine-readable reason code, e.g. for a status field.
            #vis const fn code(self) -> &'static str {
                match self {
                    #(#code_arms)*
                }
            }

            #message
        }
    })
}

/// `message()`, when the reasons have messages.
fn message(vis: &syn::Visibility, messages: &[(Ident, LitStr)]) -> Option<TokenStream> {
    if messages.is_empty() {
        return None;
    }

    let arms = messages
        .iter()
        .map(|(variant, message)| quote! { Self::#variant => #message, });
    Some(quote! {
        /// The human-readable message.
        #vis const fn message(self) -> &'static str {
            match self {
                #(#arms)*
            }
        }
    })
}

/// The code and message in a variant's `#[reason(code = "..", message = "..")]`.
fn attribute(attrs: &[Attribute]) -> syn::Result<(Option<LitStr>, Option<LitStr>)> {
    let mut code = None;
    let mut message = None;
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("reason")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("code") {
                code = Some(meta.value()?.parse()?);
                return Ok(());
            }

            if meta.path.is_ident("message") {
                message = Some(meta.value()?.parse()?);
                return Ok(());
            }

            Err(meta.error("expected `code` or `message`"))
        })?;
    }

    Ok((code, message))
}

#[cfg(test)]
mod tests {
    use proc_macro2::TokenStream;
    use quote::quote;

    use super::expand;

    #[test]
    fn a_reason_needs_only_its_name() {
        let expanded = derived(quote! { enum Reason { Opened, Locked } }).unwrap_or_default();

        assert!(expanded.contains("fn code"), "the code is the name");
        assert!(!expanded.contains("fn message"), "no message to return");
    }

    #[test]
    fn mistakes_are_named() {
        let cases = [
            (
                quote! { enum Reason { #[reason(message = "opened")] Opened, Locked } },
                "missing `#[reason(message = \"..\")]`: other reasons have one",
            ),
            (
                quote! { enum Reason { #[reason(text = "locked")] Locked } },
                "expected `code` or `message`",
            ),
            (quote! { enum Reason { Locked(u8) } }, "a reason variant has no fields"),
        ];
        for (tokens, expected) in cases {
            assert_eq!(derived(tokens), Err(expected.to_owned()));
        }
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// What the derive generates, or its error.
    fn derived(tokens: TokenStream) -> Result<String, String> {
        syn::parse2(tokens)
            .and_then(|input| expand(&input))
            .map(|expanded| expanded.to_string())
            .map_err(|error| error.to_string())
    }
}
