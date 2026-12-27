//! `#[derive(Reason)]`: a status code and message per variant.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, Ident, LitStr};

/// Expand `#[derive(Reason)]` on a fieldless enum.
///
/// # Errors
///
/// A non-enum, a variant with fields, or a variant without `#[reason(message = "..")]`.
pub(crate) fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let Data::Enum(data) = &input.data else {
        return Err(syn::Error::new(input.ident.span(), "`Reason` derives on an enum"));
    };

    let mut codes: Vec<(LitStr, Vec<Ident>)> = Vec::new();
    let mut messages = Vec::new();
    for variant in &data.variants {
        if !matches!(variant.fields, Fields::Unit) {
            return Err(syn::Error::new(variant.ident.span(), "a reason variant has no fields"));
        }

        let (code, message) = attribute(&variant.ident, &variant.attrs)?;
        match codes.iter_mut().find(|(seen, _)| seen.value() == code.value()) {
            Some((_, variants)) => variants.push(variant.ident.clone()),
            None => codes.push((code, vec![variant.ident.clone()])),
        }
        messages.push((variant.ident.clone(), message));
    }

    let name = &input.ident;
    let vis = &input.vis;
    let code_arms = codes
        .iter()
        .map(|(code, variants)| quote! { #(Self::#variants)|* => #code, });
    let message_arms = messages
        .iter()
        .map(|(variant, message)| quote! { Self::#variant => #message, });

    Ok(quote! {
        impl #name {
            /// The machine-readable reason code, e.g. for a status field.
            #vis const fn code(self) -> &'static str {
                match self {
                    #(#code_arms)*
                }
            }

            /// The human-readable message.
            #vis const fn message(self) -> &'static str {
                match self {
                    #(#message_arms)*
                }
            }
        }
    })
}

/// `#[reason(code = "..", message = "..")]`; the code defaults to the variant name.
fn attribute(variant: &Ident, attrs: &[syn::Attribute]) -> syn::Result<(LitStr, LitStr)> {
    let mut code = None;
    let mut message = None;
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("reason")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("code") {
                code = Some(meta.value()?.parse::<LitStr>()?);
                return Ok(());
            }

            if meta.path.is_ident("message") {
                message = Some(meta.value()?.parse::<LitStr>()?);
                return Ok(());
            }

            Err(meta.error("expected `code` or `message`"))
        })?;
    }

    let Some(message) = message else {
        return Err(syn::Error::new(variant.span(), "missing `#[reason(message = \"..\")]`"));
    };
    let code = code.unwrap_or_else(|| LitStr::new(&variant.to_string(), variant.span()));

    Ok((code, message))
}
