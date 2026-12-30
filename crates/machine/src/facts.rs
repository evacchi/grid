//! `#[derive(Facts)]`: every field is named after its type.
//!
//! ```text
//! struct Facts {
//!     connects_with: ConnectsWith,     the type names the field
//!     asks_for: AsksFor,
//! }
//! ```
//!
//! A fact's type then identifies its field, and no two fields share a type.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, Ident, Type};

/// Expand `#[derive(Facts)]` on a struct of named fields.
///
/// # Errors
///
/// A non-struct, unnamed fields, or a field whose name is not its type's in snake case.
pub(crate) fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let error = || syn::Error::new(input.ident.span(), "`Facts` derives on a struct with named fields");
    let Data::Struct(data) = &input.data else {
        return Err(error());
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(error());
    };

    for field in &fields.named {
        let Some(name) = &field.ident else {
            return Err(error());
        };
        let wanted = type_name(&field.ty).map(|ty| snake_case(&ty));
        if wanted.as_deref() == Some(name.to_string().as_str()) {
            continue;
        }

        let hint = wanted.map_or_else(
            || "a fact's type is a plain enum".to_owned(),
            |wanted| format!("name this fact `{wanted}`, after its type"),
        );
        return Err(syn::Error::new(name.span(), hint));
    }

    let name = &input.ident;
    Ok(quote! {
        impl #name {
            /// Every field is named after its type; `#[step]` requires it.
            #[doc(hidden)]
            pub const NAMED_BY_TYPE: () = ();
        }
    })
}

/// The name of a plain type: the last segment of a path with no generics.
fn type_name(ty: &Type) -> Option<Ident> {
    let Type::Path(path) = ty else {
        return None;
    };

    path.path
        .segments
        .last()
        .filter(|segment| segment.arguments.is_none())
        .map(|segment| segment.ident.clone())
}

/// `ConnectsWith` to `connects_with`.
fn snake_case(ty: &Ident) -> String {
    let mut snake = String::new();
    for letter in ty.to_string().chars() {
        if letter.is_uppercase() && !snake.is_empty() {
            snake.push('_');
        }
        snake.extend(letter.to_lowercase());
    }

    snake
}

#[cfg(test)]
mod tests {
    use proc_macro2::TokenStream;
    use quote::quote;

    use super::expand;

    #[test]
    fn fields_named_after_their_types_expand() {
        let error = error(quote! {
            struct Facts {
                connects_with: ConnectsWith,
                sign: super::Sign,
            }
        });

        assert_eq!(error, None, "each field is its type in snake case");
    }

    #[test]
    fn a_field_named_otherwise_is_rejected() {
        let error = error(quote! {
            struct Facts {
                presented: ConnectsWith,
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("name this fact `connects_with`, after its type"),
            "the type names the field"
        );
    }

    #[test]
    fn a_type_cannot_serve_two_fields() {
        let error = error(quote! {
            struct Facts {
                key: Key,
                other_key: Key,
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("name this fact `key`, after its type"),
            "a type identifies one field"
        );
    }

    #[test]
    fn a_fact_is_a_plain_type() {
        let error = error(quote! {
            struct Facts {
                key: Option<Key>,
            }
        });

        assert_eq!(
            error.as_deref(),
            Some("a fact's type is a plain enum"),
            "a generic type names no field"
        );
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// The first error `#[derive(Facts)]` reports on `tokens`, if any.
    fn error(tokens: TokenStream) -> Option<String> {
        let input = syn::parse2(tokens).unwrap_or_else(|_| std::process::abort());
        expand(&input).err().map(|error| error.to_string())
    }
}
