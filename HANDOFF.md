# V-max: handoff notes

Read this first when picking up development in a new session, with any assistant or account.
It says where the project stands, how the owner works, and how changes are built, tested and
released. Code-level rules for agents are in `VMAX.md`; the design is in `docs/`, published with
the landing page as the website (`web/`, `mkdocs.yml`, hosted from `deploy/site`).

## Where things stand

- **Current release: v0.24.1** on `main` (tag `v0.24.1`), including the AWS deployment (`deploy/aws`). V-max was
  called **Ved** in v0.10–v0.12 and **Venus Code** up to v0.9.0; both renames were clean breaks (no settings migration). Everything listed in `CHANGELOG.md` is shipped.
- Repository: https://github.com/nemakir92/vmax (public). Owner: `nemakir92`.
- CI, Release and Docs workflows are green; GitHub Pages is on (source: GitHub Actions).
- The Homebrew tap (`nemakir92/homebrew-tap` + `HOMEBREW_TAP_TOKEN` secret) is optional; the
  release workflow skips the tap update when the secret is missing.

### Version history

| Version | Theme |
| --- | --- |
| 0.1–0.3 | Agent loop, tools, permissions, bubblewrap/Seatbelt sandbox, credentials, curl installer |
| 0.4 | Tier 1: full-screen TUI, MCP, hooks, skills, subagents, agent teams, checkpoints, worktrees |
| 0.5 | Tier 2: SSE streaming, `ApplyPatch`, checks, LSP + `Symbols`, `vmax eval`, prompt caching, staged compaction, small model |
| 0.5.1 | Sandbox fix: credential dirs that are symlinks (WSL `~/.aws`) hidden at their real target; sandbox self-test |
| 0.6 | Tier 3: `vmax serve` (JSON-RPC), VS Code extension, `vmax daemon`, `vmax cloud run` |
| 0.6.1 | VS Code extension rebuilt in the style of Claude Code's (native diffs, in-panel sign-in) |
| 0.6.2 | `Browser` tool (Chrome DevTools Protocol) and clipboard image paste |
| 0.7.0 | Tier 4: signed releases (attestations, SBOM, cargo-deny), Homebrew, managed policy, audit log, OpenTelemetry, docs site, community files |
| 0.7.1 | Fix: agent-team stop race (teammates could miss a stop request and hang 10 s) |
| 0.8.0 | Reasoning controls: effort/thinking settings, `/effort`, `/think`, ultrathink, thinking display, Claude thinking round-trip |
| 0.10.0 | Renamed from Venus Code to Ved (command `ved`, repo `nemakir92/ved-code`) |
| 0.10.1 | Monitoring page renamed to Ved Ops (`ved ops`, `VED_OPS_TOKEN`) |
| 0.11.0 | V-max Server: multi-user web app, per-person sandboxes, key gateway, budgets, admin page (`vmax server`) |
| 0.12.x | Server on AWS (`deploy/aws`), single sign-on, `login --server`, Git proxy, internet allowlist, idle stop (first as `cloud-v` pre-releases, then merged into `main`) |
| 0.13.0 | Renamed from Ved to V-max (command `vmax`, repo `nemakir92/vmax`), clean break |
| 0.20.0 | Project K step 1 (K1): organisations and memberships in V-max Server, a `Store` trait (`server/db/`) over SQLite and Postgres (row-level security), in-place upgrade with `vmax.db.pre-k` backup |
| 0.21.0 | K2: projects as records (sharing with teams or the organisation), teams, viewer role, `vmax server org`, per-organisation data keys (`server/keys.rs`), cross-tenant suite (`python/tests/test_server_tenants.py`) |
| 0.22.0 | K3: API v1 (`server/api.rs`, route table → OpenAPI), API keys with scopes, sessions over the runner (`runner::Client`), SSE events, rate limits, idempotency; web app on v1; `docs/api.md`, `python/tests/test_api.py` |
| 0.24.1 | Fix: the Windows build (the Docker sandbox's account and ownership calls are Unix-only; `own_ids`, `is_root`, `give` in `server/sandbox.rs`) |
| 0.24.0 | K5: background tasks (`server/tasks.rs`: scheduler and runs; `task_git.rs`: `vmax task-git`, the Git steps run inside the sandbox), task sandboxes and one-off commands in `server/runner.rs`, schema 4 (`tasks`), tasks in API v1, the task board (`server_page/tasks.html`, `tasks.js`); `python/tests/test_tasks.py` (bubblewrap, or Docker with `VMAX_TEST_RUNNER_IMAGE`) |
| 0.23.0 | K4: runner interface (`server/sandbox.rs`: bwrap, docker, none), Docker sandboxes on an internal network, compose install and images (`deploy/docker/`, Release `images` job), saas profile and `vmax server org limits`; `python/tests/test_server_docker.py` (needs Docker and `VMAX_TEST_RUNNER_IMAGE`) |
| 0.9.0 | Monitoring (now V-max Ops): `vmax ops` web page, privacy-safe usage log, team view, richer audit/OTel records |

### Deliberately deferred

- Package managers other than Homebrew (Scoop, winget, apt).

## Next on the roadmap

In the owner's agreed order of payoff (see also `docs/ROADMAP.md`):

1. **Cleanup (v0.8.1):** replace `chrono` with `jiff` and drop the RUSTSEC-2026-0543 exception in
   `deny.toml`; move GitHub Actions off deprecated Node 20; fix `ResourceWarning`s in the Python tests.
2. **More surfaces:** JetBrains plugin and TypeScript SDK on the `vmax serve` protocol; session
   handoff between devices.
3. **Plugin marketplace:** `vmax plugin install <git-url>` with pinned hashes and signature checks.
4. **Voice and computer use:** push-to-talk with local Whisper; desktop control with per-app approval.
5. **Native Windows sandbox:** restricted low-integrity token + Job Object
   (`security/sandbox_windows.rs`, tested by the `windows` CI job). It does not block the
   network (AppContainers could, but cannot open `NUL`, which breaks git). Still to do: an
   optional network block, Windows release
   archives + `install.ps1`, and hooks/daemon/eval/cloud without a POSIX shell.

## How the owner works

- Windows with **WSL2 (Ubuntu)**. Repo checkout: `~/ai/vmax`. Downloads go to `~/ai/v4`.
- The owner usually applies changes as a **patch file** made against the current `main`, rather
  than pulling a branch. Deliver: the `.patch`, a Linux x86_64 binary tarball
  (`vmax-x86_64-unknown-linux-gnu.tar.gz` + `.sha256`), and the VS Code extension **zipped**
  (`vmax-X.Y.Z-vsix.zip`) because a bare `.vsix` can't be downloaded from the chat.
- Hard requirement from the owner: **"The harness should have all security measures."** API keys
  must never be readable by the agent. Treat any change that weakens a security layer as a bug.
- Installation must work with `curl`, not `cargo`.

### Publishing a release

```bash
cd ~/ai/vmax
git switch release-v04 && git pull --ff-only origin main
git apply ~/ai/v4/vXYZ.patch
git add -A && git commit -m "vX.Y.Z: <summary>"
git push origin release-v04:main
git tag vX.Y.Z && git push origin vX.Y.Z
```

`release-v04` is a local branch that tracks `origin/main`; the push goes to `main`. The tag
triggers `release.yml`. After it is green, check from the published release:

```bash
curl -fsSL https://raw.githubusercontent.com/nemakir92/vmax/main/install.sh | VMAX_VERIFY_ATTESTATION=1 sh
vmax --version
gh attestation verify vmax-x86_64-unknown-linux-gnu.tar.gz --repo nemakir92/vmax
```

Installing a local extension build: `unzip -o vmax-X.Y.Z-vsix.zip && code --install-extension ~/ai/v4/vmax-X.Y.Z.vsix`.

## Making a change

1. Bump the version in `Cargo.toml` (`[workspace.package] version`) and
   `editors/vscode/package.json` together.
2. Add a `CHANGELOG.md` entry; update `docs/ROADMAP.md`, `README.md` and the relevant page in
   `docs/` (and the `nav:` in `mkdocs.yml` for a new page; `python3 web/build.py` must pass).
3. Run every check below; all must pass. CI runs the same.
4. Produce the patch against `origin/main` and confirm it applies (`git apply --check`).

### Checks

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo build && python3 -m unittest discover python/tests      # needs bubblewrap; Docker test skips without Docker
(cd editors/vscode && npm ci && npm run compile && npm test)
cargo deny check                                               # advisories need network
```

### Testing conventions

- **Mock provider:** `-m mock/m` with `VMAX_MOCK_SCRIPT=<file.json>` (a list of steps; each step a
  list of `{"text"}`, `{"thinking"}` or `{"tool", "input"}` blocks). `VMAX_MOCK_RECORD=<file>`
  writes one JSON line per request (model, reasoning, message count) for assertions.
  `VMAX_MOCK_STREAM_MS` slows streaming for UI screenshots.
- **End-to-end tests** (`python/tests/test_e2e.py`) run the real binary headless with
  `--output-format stream-json` and assert on events and files. Every user-visible behaviour and
  every security guard gets one.
- **VS Code tests** (`editors/vscode/src/test/rpc.test.ts`) drive `vmax serve` over JSON-RPC and
  load `media/chat.js` in a stub DOM (`window.onAgentEvent` is exposed for tests).
- **Flaky-test rule:** reproduce under load before changing a test. The v0.7.1 fix came from
  looping one test 150 times with CPU hogs running; it was a real race, not a bad test.
- `vmax ops` page changes: generate sample usage files, run `vmax ops --no-open` with
  `VMAX_OPS_TOKEN` set, and screenshot `http://127.0.0.1:PORT/#token=…` in headless Chrome
  (light and dark).
- UI changes: render the TUI in a pty (pyte) and screenshot it, and render the webview HTML in
  headless Chrome with a stubbed `acquireVsCodeApi`, before shipping.

## Architecture in one screen

- `crates/vmax-core` (lib `vmax_core`): `runtime` builds everything from settings + managed
  policy; `agent` runs the loop; `providers/` (`anthropic`, `openai`, `mock`, `sse`) translate
  `types.rs` to and from the wire format; `tools/`; `security/` (`permissions`, `paths`,
  `commands`, `sandbox`, `secrets`); `config` + `managed`; `session`, `checkpoint`, `compaction`;
  `team`, `worktree`; `hooks`, `extensions`, `mcp`, `lsp`, `checks`; `reasoning`; `audit` (audit log, usage log, OpenTelemetry).
- `crates/vmax-cli` (bin `vmax`): `main`, `session` (slash commands), `tui/`, `term`, `serve`,
  `daemon`, `cloud`, `eval`, `ops` (+ `ops_page/`, the embedded web page), `server/` (V-max Server: `db`, `crypto`, `gateway`, `runner`, `web`, `sso`, `git`, `egress`; AWS deployment in `deploy/aws`; pages in `server_page/`, reusing `editors/vscode/media/chat.js`), `login`,
  `update`, `clipboard`, `tracker`.
- Rules that hold everywhere: the core never prints (everything is an `AgentEvent`); every tool
  call goes through the permission engine; provider adapters contain no harness logic; project
  settings that can run code apply only after `vmax trust`; managed policy can only tighten.
- Full write-up with diagrams: the "V-max — System Architecture" document (ask the owner
  for an export) and `docs/`.

## Known gaps worth remembering

- Claude thinking requests were verified against the API docs and unit tests, and the owner
  confirmed v0.8.0 works with a real model; OpenAI-compatible reasoning pass-back
  (`send_reasoning`) has only been tested with the mock provider.
- The audit chain detects edits but not deletion of a whole monthly file.
