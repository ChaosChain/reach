# Contributing

```sh
cargo test --locked
cargo clippy --all-targets --locked
```

- Use made-up homes and secrets in tests. `tests/common` makes them. Never commit a real scan.
- A new place to read goes in `src/sources.rs` and [the list](docs/what-reach-reads.md), with the reason in the pull request.
- A new or changed rule needs a case that matches, a case that looks close and doesn’t, and a new ruleset version.
- Reach has no network code, starts no program, and leaves out every value it recognises as a secret. Changes that need any of those won’t be merged.
- Write for someone reading it for the first time. Say what was seen, what could follow, and what to change.
