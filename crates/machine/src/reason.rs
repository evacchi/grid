//! `#[derive(Reason)]`: a status code per variant, and optionally its message and error.
//!
//! ```text
//! #[reason(error = StoreError)]                      the type `error()` returns
//! enum Reason {
//!     Redeemed,                                      a code alone
//!     #[reason(error = StoreError::NameTaken)]
//!     NameTaken,                                     the error a caller gets
//! }
//! ```

use proc_macro2::TokenStream;
use quote::quote;
use syn::{Attribute, Data, DeriveInput, Expr, Fields, Ident, LitStr, Type};

/// Expand `#[derive(Reason)]` on a fieldless enum.
///
/// # Errors
///
/// A non-enum, a variant with fields, messages on only some variants, or a variant's error
/// without the enum's error type.
pub(crate) fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let Data::Enum(data) = &input.data else {
        return Err(syn::Error::new(input.ident.span(), "`Reason` derives on an enum"));
    };

    let mut codes: Vec<(LitStr, Vec<Ident>)> = Vec::new();
    let mut messages = Vec::new();
    let mut errors = Vec::new();
    let mut silent = None;
    for variant in &data.variants {
        if !matches!(variant.fields, Fields::Unit) {
            return Err(syn::Error::new(variant.ident.span(), "a reason variant has no fields"));
        }

        let Said { code, message, error } = attribute(&variant.attrs)?;
        let code = code.unwrap_or_else(|| LitStr::new(&variant.ident.to_string(), variant.ident.span()));
        match codes.iter_mut().find(|(seen, _)| seen.value() == code.value()) {
            Some((_, variants)) => variants.push(variant.ident.clone()),
            None => codes.push((code, vec![variant.ident.clone()])),
        }
        match message {
            Some(message) => messages.push((variant.ident.clone(), message)),
            None => silent = Some(variant.ident.clone()),
        }
        if let Some(error) = error {
            errors.push((variant.ident.clone(), error));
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
    let error = error(vis, error_type(&input.attrs)?, &errors)?;

    Ok(quote! {
        impl #name {
            /// The machine-readable reason code, e.g. for a status field.
            #vis const fn code(self) -> &'static str {
                match self {
                    #(#code_arms)*
                }
            }

            #message

            #error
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

/// `error()`, when the enum names its error type.
fn error(vis: &syn::Visibility, ty: Option<Type>, errors: &[(Ident, Expr)]) -> syn::Result<Option<TokenStream>> {
    let Some(ty) = ty else {
        return match errors.first() {
            None => Ok(None),
            Some((variant, _)) => Err(syn::Error::new(
                variant.span(),
                "name the error type on the enum: `#[reason(error = SomeError)]`",
            )),
        };
    };

    let arms = errors
        .iter()
        .map(|(variant, error)| quote! { Self::#variant => ::core::option::Option::Some(#error), });
    Ok(Some(quote! {
        /// The error a caller gets; `None` when the reason is not a refusal the caller sees.
        #vis fn error(self) -> ::core::option::Option<#ty> {
            #[allow(unreachable_patterns, reason = "every reason may have an error")]
            match self {
                #(#arms)*
                _ => ::core::option::Option::None,
            }
        }
    }))
}

/// What a variant's `#[reason(..)]` says.
#[derive(Default)]
struct Said {
    /// The code; the variant's name when absent.
    code: Option<LitStr>,

    /// The message.
    message: Option<LitStr>,

    /// The error.
    error: Option<Expr>,
}

/// The type in the enum's `#[reason(error = SomeError)]`.
fn error_type(attrs: &[Attribute]) -> syn::Result<Option<Type>> {
    let mut ty = None;
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("reason")) {
        attr.parse_nested_meta(|meta| {
            if !meta.path.is_ident("error") {
                return Err(meta.error("expected `error`"));
            }
            ty = Some(meta.value()?.parse()?);
            Ok(())
        })?;
    }

    Ok(ty)
}

/// A variant's `#[reason(code = "..", message = "..", error = ..)]`.
fn attribute(attrs: &[Attribute]) -> syn::Result<Said> {
    let mut said = Said::default();
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("reason")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("code") {
                said.code = Some(meta.value()?.parse()?);
                return Ok(());
            }

            if meta.path.is_ident("message") {
                said.message = Some(meta.value()?.parse()?);
                return Ok(());
            }

            if meta.path.is_ident("error") {
                said.error = Some(meta.value()?.parse()?);
                return Ok(());
            }

            Err(meta.error("expected `code`, `message` or `error`"))
        })?;
    }

    Ok(said)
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
        assert!(!expanded.contains("fn error"), "no error to return");
    }

    #[test]
    fn an_error_is_what_the_caller_gets() {
        let expanded = derived(quote! {
            #[reason(error = StoreError)]
            enum Reason {
                Opened,
                #[reason(error = StoreError::Locked)]
                Locked,
            }
        })
        .unwrap_or_default();

        assert!(expanded.contains("Option < StoreError >"), "of the enum's error type");
        assert!(expanded.contains("Some (StoreError :: Locked)"), "as written");
    }

    #[test]
    fn mistakes_are_named() {
        let cases = [
            (
                quote! { enum Reason { #[reason(message = "opened")] Opened, Locked } },
                "missing `#[reason(message = \"..\")]`: other reasons have one",
            ),
            (
                quote! { enum Reason { #[reason(error = StoreError::Locked)] Locked } },
                "name the error type on the enum: `#[reason(error = SomeError)]`",
            ),
            (
                quote! { enum Reason { #[reason(text = "locked")] Locked } },
                "expected `code`, `message` or `error`",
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
