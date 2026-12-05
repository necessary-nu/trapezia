pub(crate) fn quote_identifier(identifier: &str) -> String {
    identifier
        .split('.')
        .map(|part| format!(r#""{}""#, part.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::quote_identifier;

    #[test]
    fn quotes_simple_and_qualified_identifiers() {
        assert_eq!(quote_identifier("users"), r#""users""#);
        assert_eq!(quote_identifier("public.users"), r#""public"."users""#);
    }

    #[test]
    fn escapes_embedded_quotes_instead_of_interpreting_sql() {
        assert_eq!(
            quote_identifier(r#"users"; DROP TABLE users; --"#),
            r#""users""; DROP TABLE users; --""#
        );
    }
}
