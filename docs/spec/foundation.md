# Foundation

Shared PostgreSQL utilities and crate-level invariants.

## PostgreSQL Identifier Quoting

> [spec:trapezia:req:postgres.identifier]
> PostgreSQL identifier quoting (`quote_identifier`) MUST split an input
> identifier on `.`, wrap each segment in ASCII double quotes (`"`), and
> rejoin the segments with `.`, producing `"users"` for unqualified names
> and `"public"."users"` for schema-qualified names.

> [spec:trapezia:req:postgres.identifier.quote-escaping]
> Before wrapping an identifier segment in double quotes, `quote_identifier`
> MUST escape every embedded double-quote character (`"`) by doubling it to
> `""` so that untrusted characters cannot terminate the quoted identifier
> or inject SQL syntax.
