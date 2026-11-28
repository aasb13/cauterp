## What changed

<!-- The behaviour this lands and why it is needed. Link the issue or the
documentation it closes. -->

## Verification

<!-- What you ran and what it showed. `make check` is formatting, lints, unit
tests and the `--dump-config` round trip; `make smoke` builds the release
profile and runs the end-to-end test against a real listener. Report the result,
not the intent. -->

## Checklist

- [ ] `make check` passes: `cargo fmt --all -- --check`, `clippy -D warnings`, `cargo test`, `--dump-config` round trip
- [ ] `make smoke` when the listener, TLS, routing, upgrade or reload path changed
- [ ] config schema changes update all four: the structs, `DEFAULT_CONFIG`, `config.yaml`, the README
- [ ] README or `docs/` updated where behaviour, the config surface or a documented guarantee moved
- [ ] invariants intact: fail-closed TLS, SNI/Host disagreement answers `444`, reload is all-or-nothing, one pooled backend client, `panic = "unwind"`
- [ ] edition 2024 syntax left as written; `--locked` kept; `Cargo.lock` not rewritten
- [ ] no certificate, key or secret committed; `certs/` stays out of the tree

## Assisted by

<!-- Optional: <provider>/<model>. Leave the section out when unaided. -->
