# Contributing

cauterp holds the public port in front of every backend an operator runs, so a
bug here is usually a bug in all of them at once. Small changes that do one
thing review best, and the `Makefile`, `.github/workflows/ci.yml` and `AGENTS.md`
win wherever they disagree with this page.

## Toolchain

Rust **edition 2024**, MSRV **1.96** (the `rust-version` in `Cargo.toml`). The
code uses 2024-edition `let ... &&` chains on purpose — don't "fix" them to
older syntax. The build needs a C toolchain (`build-essential cmake perl
pkg-config` on Debian or Ubuntu) because rama's `aws-lc` provider vendors and
compiles aws-lc. CI installs stable with the `clippy` and `rustfmt` components.

## Running it locally

Nothing needs root. Every path has a flag and a `CAUTERP_*` environment variable
(`CAUTERP_CONFIG`, `CAUTERP_CERTS_DIR`, `CAUTERP_HTTPS_ADDR`, and the rest of the
README's table), and `RUST_LOG` sets the level. The README's "Run it in five
commands" goes from a throwaway backend through self-signed certificates under
`certs/` to a listener on `127.0.0.1:8443`. `--validate` checks the config and
certificates without binding; `--dump-config` prints the normalised config.

## Verifying a change

Both targets pass `--locked`, so neither rewrites `Cargo.lock`:

| Target | What it covers |
| --- | --- |
| `make check` | `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and the `--dump-config` round trip. |
| `make smoke` | Release build plus `scripts/smoke-test.sh`: real TLS, real backends, a real `SIGHUP` reload (needs `curl`, `openssl`, `python3`). |

CI runs both as separate jobs on every push and pull request. `make check` green
is the floor for a PR; add `make smoke` when you touched the listener, TLS,
routing, upgrade or reload path, and `make validate` for config or certificate work.

## Invariants a change must not break

- **Fail-closed TLS.** No SNI, or an SNI with no certificate on disk, aborts the handshake and presents nothing. Never add a fallback certificate to make a handshake succeed; a `default` section is the only opt-in.
- **Anti-smuggling.** An SNI and an HTTP `Host` that disagree answer `444`, including on the catch-all and the `service` domain. A lookup that answers before that comparison is a security bug.
- **All-or-nothing reload.** A failed config parse or certificate load on `SIGHUP` swaps nothing, and the old config and certificates keep serving.
- **One pooled backend client.** `build_backend_client` is process-wide and `Clone`; never replace it with a per-request client.
- **`panic = "unwind"`.** One bad request must not take the daemon down; do not switch the release profile to `abort`.

## Commits

One plain declarative sentence per commit, with no `feat:`/`fix:`/`chore:` prefix
— history reads "Reject a Host header that disagrees with the SNI", not "fix:
host check". Keep a commit to one concern, and `Cargo.lock` out of an unrelated one.

## Pull requests

Fork, branch off `master`, keep the change to one concern, and fill in
`.github/PULL_REQUEST_TEMPLATE.md` when you open the PR. Its checklist is the
verification above plus the config-schema and secret rules; a schema change
updates the structs, `DEFAULT_CONFIG`, `config.yaml` and the README together.
Report what the run showed rather than what it should do.

## Security reports

A vulnerability goes to [SECURITY.md](SECURITY.md), privately — never a public
issue, pull request or discussion. That file also lists the guarantees in scope
to break and the behaviour that is a documented operator choice, not a bug.

## Automated agents

If you are an agent rather than a person, read [AGENTS.md](AGENTS.md) before
touching anything: the worktree, build-budget and git rules it describes are
this repository's, not general advice.
