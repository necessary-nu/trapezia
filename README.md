# Trapezia

Let the crab guard you.

## Features

| Feature      | Default | Provides |
|--------------|---------|----------|
| `bankid`     | yes     | `strategy::bankid`: BankID authentication and signing over the RP API v6.0, from a caller-supplied endpoint, trust anchor and client identity |
| `passkey`    | yes     | `strategy::passkey`: discoverable passkey registration and authentication over webauthn-rs |
| `session`    | no      | `session`: the `SessionBackend` trait and its in-memory backend |
| `redis`      | no      | the Redis session backend, and Redis stores for BankID orders and magic links |
| `postgres`   | no      | the Postgres user store, and the Postgres and Redis app-auth backend (with `appauth` and `redis`) |
| `password`   | no      | `strategy::password` (argon2id), `username` and the `user` store |
| `magic-link` | no      | `strategy::magic_link` |
| `appauth`    | no      | `appauth` |

The BankID and passkey strategies hold no ceremony state: each start returns the state, which the caller keeps on
its server and passes back to finish the ceremony.

## License

Licensed under either of these:

- Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
  https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  https://opensource.org/licenses/MIT)

### Contributing

Unless you explicitly state otherwise, any contribution you intentionally submit
for inclusion in the work, as defined in the Apache-2.0 license, shall be
dual-licensed as above, without any additional terms or conditions.