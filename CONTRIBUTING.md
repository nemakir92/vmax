# Contributing to V-max

Thanks for helping! Bug reports, docs fixes, new tools and provider adapters are all welcome.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on the approach.
- Security problems: please follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Building and testing

You need Rust (stable), Python 3, git and, on Linux, `bubblewrap` and `ripgrep`.

```bash
cargo build
cargo test                                          # unit tests
python3 -m unittest discover python/tests -v        # end-to-end tests against target/debug/vmax
cargo fmt --all --check && cargo clippy --all-targets
cargo deny check                                    # licences, advisories, sources
```

End-to-end tests use the scripted `mock` provider, so they need no API key. Tests that need
extras (a browser, Docker, a language server) skip themselves when those are missing.

The VS Code extension lives in `editors/vscode`:

```bash
cd editors/vscode && npm ci && npm run compile && npm test && npm run package
```

## Project layout

| Path | What |
|---|---|
| `crates/vmax-core` | the agent runtime: loop, providers, tools, permissions, sandbox, MCP, teams |
| `crates/vmax-cli` | the `vmax` binary: TUI, classic REPL, headless, serve, daemon, eval, cloud |
| `python/vmax_sdk` | Python SDK and the Harbor (Terminal-Bench) adapter |
| `editors/vscode` | VS Code extension (talks to `vmax serve --stdio`) |
| `docs/` | user and admin docs, protocol, security model, roadmap (published as the docs site) |

## Guidelines

- **Security first.** New tools must declare the right `ToolKind` and subject so the permission
  engine can judge them; anything that runs code goes through the sandbox; anything reading
  outside content returns it as untrusted. Add an end-to-end test for the guard you rely on.
- Keep changes focused and tested. A bug fix comes with a test that fails without it.
- Run `cargo fmt` and keep `cargo clippy` free of new warnings.
- User-facing changes get a line in [CHANGELOG.md](CHANGELOG.md) and, if needed, docs.
- Commit messages: imperative summary line (≤ 72 chars), then why.

## Licence

By contributing you agree that your contribution is licensed under the Apache License 2.0, the licence of this project (see [LICENSE](LICENSE)). Under section 5 of that licence, contributions include a patent licence.
