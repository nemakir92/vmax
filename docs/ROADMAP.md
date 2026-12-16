# Roadmap and capability status

Status: **Shipped**; **Partly**: partly shipped, or available through an extension point; **Planned**: not built yet.

| # | Capability | Status | Where / how |
|---|---|---|---|
| 1 | Multi-file codebase editing and refactoring | Shipped | `Read`/`Write`/`Edit`/`ApplyPatch` (atomic multi-file)/`Glob`/`Grep`/`Symbols`/`Lsp`; read-before-write and stale-file protection; diffs in results |
| 2 | Autonomous shell, build and test execution | Shipped | `Bash` tool (sandboxed, timeouts, cancellation), allow-rules for unattended runs |
| 3 | Iterative error debugging and self-correction | Shipped | Errors returned to the model, nudge after 3 identical failures, max-token continuation, language-server errors after every edit, configured `checks` that must pass before finishing, `Stop` hooks |
| 4 | Read-only planning and automated code review | Shipped | `plan` mode + `ExitPlanMode` approval, `/review`, `/security-review`, reviewer subagents; `vmax review` (findings with file, line and severity; `--json`, `--fail-on`) and a GitHub Action posting pull-request reviews with inline comments, without repeating earlier findings |
| 5 | Sandboxed execution and configurable permission modes | Shipped | 4 modes, allow/ask/deny rules, bubblewrap / Seatbelt sandbox, hard guards |
| 6 | Full Git workflow and pull request automation | Shipped | `/commit`, `/pr` (gh / glab), git safety prompt, push/force-push guards, CI review pipelines |
| 7 | Checkpoints, snapshots and session rewind | Shipped | Per-prompt file checkpoints, `/rewind`; git snapshots with `/snapshot` and `/restore` |
| 8 | Context compaction and persistent cross-session memory | Shipped | Auto and manual compaction; `Memory` tool, `#` notes, `memory.md` per project and per user; JSONL sessions with resume |
| 9 | Repo-level instruction files | Shipped | `VMAX.md`, `AGENTS.md`, `CLAUDE.md`, nested directories, `VMAX.local.md`, `/init` |
| 10 | Reusable skills, plugins and slash commands | Shipped | `SKILL.md` skills + `Skill` tool, `commands/*.md` with `$ARGUMENTS`, plugins bundling skills/commands/agents/hooks/MCP. Planned: marketplace and install command |
| 11 | Deterministic lifecycle hooks and custom rules | Shipped | 7 hook events, exit-2 blocking, JSON decisions, permission rules |
| 12 | Isolated subagents and parallel orchestration | Shipped | `Task` subagents (parallel, bounded depth) **plus agent teams**: long-lived teammates, a shared task board with dependencies, inter-agent messaging, automatic lead wake-ups, `/agent` switching and `/team` |
| 13 | Git worktree isolation for parallel runs | Shipped | `Task` with `isolation: "worktree"`, `vmax -w <name>`; auto-cleanup when nothing changed |
| 14 | Isolated cloud task delegation | Shipped | `vmax cloud run` (Docker/Podman, key-injecting proxy, branch / PR). Planned: hosted runners |
| 15 | Model Context Protocol integrations | Shipped | stdio + Streamable HTTP, paginated tool listing, image results, OAuth sign-in (`vmax mcp login`, discovery, dynamic registration, PKCE, refresh, URL-bound tokens), resources (`ListMcpResources` / `ReadMcpResource`), prompts as `/mcp__server__prompt` commands |
| 16 | Built-in browser, UI inspection, computer-use verification | Shipped | `Browser` tool over the DevTools protocol: navigate, text snapshot with element refs, click/type/press/scroll, screenshots the model sees, console + failed requests, request filtering. Planned: desktop computer use |
| 17 | Multimodal image input, asset generation, document creation | Shipped | Image input (`--image`, `@img.png`, `Read`, clipboard paste in the terminal and VS Code, browser screenshots); native PDF reading (text by page, page ranges, scanned pages rendered as images, `@file.pdf`); `GenerateImage` with OpenAI-compatible image models. Document creation via skills/MCP |
| 18 | Voice-driven coding and steering | Planned (Phase 2) | See design below |
| 19 | Scheduled background automations and monitoring loops | Shipped | `vmax daemon` (cron/interval jobs, logs, Slack/desktop/command notifications, service install), `vmax loop`, CI `schedule:` examples |
| 20 | Headless CI/CD integration | Shipped | `-p`, JSON / stream-JSON output, exit codes; GitHub Actions and GitLab CI examples |
| 21 | Cross-surface support (CLI, IDE, desktop, web, mobile) | Partly | Shipped: CLI, VS Code, and the `vmax serve` app server (stdio + WebSocket). Planned: JetBrains, desktop and web apps on the same protocol |
| 22 | Cross-device session handoff and chat triggers | Partly | Shipped: `@vmax` mention trigger (GitHub Actions); sessions are portable JSONL. Planned: handoff through `vmax serve` + sync |
| 23 | Programmatic Agent SDKs | Shipped | Rust: `vmax-core` (`vmax_core::build` → `Agent::run`). Python: `vmax_sdk` (`query`, `run`, `run_sync`). Planned: TypeScript SDK |
| 24 | Model routing and failover | Shipped | `router` settings: per-prompt rules (keywords, length, images), fallback models on outages and rate limits, switch to a cheaper model at a budget warning; `/router` |

## v0.4: professional terminal experience (Tier 1)
* Full-screen interface (ratatui): markdown and syntax highlighting, collapsible tool output, coloured diffs, inline approvals with a diff preview, plan approval panel, command completion, history, mouse scrolling, classic fallback.
* Status line with model, context %, live USD cost (built-in price table, overridable), branch, mode, sandbox; `/cost`, `/status`, `/copy`; `total_cost_usd` in JSON output.
* `vmax update` with checksum verification and a daily new-version notice.
* `vmax login / logout / auth` with OS keychain storage (0600-file fallback) and key verification.
* First-run setup wizard (`vmax setup`): provider, key, model, system check.

## v0.5: provable quality (Tier 2)
* **Eval harness** `vmax eval`: JSON task suites with hidden tests, sandboxed checks, parallel runs, repeats, oracle mode, results.jsonl + summary.md; built-in `smoke` suite; SWE-bench predictions; Terminal-Bench 2.0 via a Harbor adapter.
* **LSP + code index**: `Lsp` tool (diagnostics, definition, references, hover, symbols, workspace symbols) over sandboxed language servers, compiler errors after every edit, `Symbols` repo index.
* **Patch edits + check loop**: atomic multi-file `ApplyPatch` (envelope and unified-diff formats), `checks` that run after edits and feed failures back.
* **Context tuning**: tool-schema cache breakpoint, OpenAI `prompt_cache_key`, staged compaction using exact token counts, working set kept across summaries, small-model routing for summaries and `model: small` subagents.
* **Streaming** replies over SSE with mid-stream recovery.

## v0.6: reach — IDE, background, cloud (Tier 3)
* `vmax serve`: JSON-RPC app server over stdio and an authenticated localhost WebSocket ([protocol](PROTOCOL.md)).
* VS Code extension (`editors/vscode`): chat panel, streaming, diff approvals, plan review, ask-about-selection, status bar cost.
* `vmax daemon`: interval/cron jobs, run logs, webhook/desktop/command notifications, systemd/launchd install.
* `vmax cloud run`: disposable Docker/Podman containers, key-injecting proxy (keys never in the container), result as a branch or PR.
* Browser tool (v0.6.2): headless Chrome over CDP with request filtering; clipboard image paste in the terminal (Ctrl+V / Alt+V, `/image`).

## v0.7: trust and adoption (Tier 4)
* **Signed releases**: GitHub build-provenance attestations for every archive and the VS Code extension, a CycloneDX SBOM with its own attestation, `cargo-deny` in CI (advisories, licences, bans, sources), and optional attestation checks in `install.sh` and `vmax update --verify-attestation`.
* **Homebrew**: `brew install nemakir92/tap/vmax`; the release workflow renders the formula and updates the tap.
* **Managed settings** that only tighten: deny/ask rules, `disable_bypass`, `managed_allow_only`, required sandbox, provider and model allow-lists, feature switches, MCP allow-list, update controls; `vmax policy`.
* **Audit log** (hash-chained JSONL, `vmax audit verify|tail`) and **OpenTelemetry** export (OTLP/HTTP logs and metrics).
* **Docs and community**: mdBook site published to GitHub Pages, admin and configuration guides, SECURITY/CONTRIBUTING/CODE_OF_CONDUCT, issue and PR templates, CHANGELOG.
* Deferred at the time: a native Windows sandbox (Job Objects), since added (see "Native Windows sandbox" below). Other package managers (Scoop, winget, apt) are not planned yet.

## v0.8: reasoning controls
* One `effort` setting (`none` … `max`) mapped to Claude adaptive thinking + `output_config.effort`, manual `budget_tokens` for older Claude models, OpenAI `reasoning_effort` and OpenRouter `reasoning`.
* `--effort` / `--thinking`, `/effort`, `/think on|off|show|hide`, the **ultrathink** keyword, `reasoning` in settings, `session/setReasoning` in `vmax serve`, and an effort picker in VS Code.
* Thinking streams live in the terminal and VS Code, collapses to "Thought for Ns", and expands with ctrl+o or a click.
* Claude thinking blocks (with signatures, and redacted blocks) are kept and sent back, so reasoning carries across tool calls; earlier versions dropped them.
* Reasoning text from OpenAI-compatible servers (`reasoning_content` / `reasoning`), optional pass-back with `send_reasoning`, and reasoning-token counts in `/cost`, usage events and the audit log.

## v0.9: monitoring (V-max Ops)
* `vmax ops`: a local, read-only web page with spend, sessions, model speed and failures, tool calls and errors, safety decisions and approval waits; filters by time range, person, project, surface and model; hourly or daily charts with table views; light and dark themes.
* Usage log on by default (`~/.vmax/usage`, 0600, six months): numbers and names only, never prompts, commands, paths or output. `usage_log` settings; `vmax doctor` shows where it is.
* Team view from a folder of audit or usage logs (`--dir`), shareable with a fixed token (`VMAX_OPS_TOKEN`) and `--host`.
* Security: loopback by default, bearer token kept out of URLs sent to the server, Host check, strict CSP, GET only; `disable: ["ops"]` in managed policy.
* Richer records for audit and OpenTelemetry too: model-call latency and cost, failed model calls by cause (`model_error`, `vmax.model.errors`), approval wait time, surface and project.

## v0.11: V-max Server
* `vmax server`: accounts and invites, a bubblewrap sandbox per person, a key gateway with organisation or personal keys, monthly budgets and an allowed-model list, the web app (the VS Code chat view), an admin page with V-max Ops. See docs/server.md.
* Next: see v0.12.

## v0.12: V-max Server on AWS
* Single sign-on (OIDC; Cognito + Google Workspace), `vmax login --server`, Git through the server, internet allowlist, idle stop, `deploy/aws` (Terraform). See docs/aws.md.
* Next: Postgres and several runner machines (the "grow" step), a network namespace per sandbox, SAML.

## Project K: a platform on V-max Server
One codebase for a public SaaS and self-hosted installs, with organisations, an Agent API, a team
dashboard, a workspace in the browser and a task board for background agents. Phase 1 lays the
foundations in four releases:

| Release | Contents | Status |
|---|---|---|
| K1 (v0.20) | Storage layer with organisations and memberships; SQLite and Postgres (row-level security); in-place upgrade | Shipped |
| K2 (v0.21) | Projects as records with team or organisation sharing, teams, the viewer role, per-organisation data keys, several organisations per server, cross-tenant test suite | Shipped |
| K3 (v0.22) | API v1 with API keys and scopes, sessions with live events, an OpenAPI description; the web app moves onto it | Shipped |
| K4 (v0.23) | Runner interface with a Docker runner on an internal network, `docker compose` install with published images, `saas` profile with per-organisation limits | Shipped |

Phase 2 builds the experiences on those foundations:

| Release | Contents | Status |
|---|---|---|
| K5 (v0.24, 0.24.1) | Background tasks: each in its own sandbox and Git worktree, on its own branch; a task board in the web app with approvals, follow-ups, diffs and logs; tasks in API v1; per-organisation task limits | Shipped |
| K6 | TypeScript SDK for API v1 (projects, sessions, tasks, live events) | Planned |
| K7 | JetBrains plugin on `vmax serve` and `vmax login --server` | Planned |
| K8 | Team dashboard: an organisation's tasks, sessions, spend and waiting approvals in one place | Planned |
| K9 | Workspace in the browser: files, editor and terminal next to the chat | Planned |

## Phase 2: richer local agent
* ~~Streaming responses~~ (shipped in v0.5). ~~Extended thinking / reasoning-effort controls~~ (shipped in v0.8).
* ~~Mid-run steering~~ — shipped with agent teams: the prompt stays live and messages are delivered at the agent's next step.
* **Voice:** push-to-talk in the REPL. Audio is captured with `cpal` and transcribed by local whisper.cpp (private by default) or a provider STT endpoint. Voice commands go into the same steering queue, and replies can be spoken through TTS.
* **Native browser tool:** a headless Chromium driven over CDP (`chromiumoxide`) with `navigate`, `click`, `type`, `screenshot`, DOM snapshot and console/network logs, so the agent can check UI changes against a local dev server. It sits under a separate `Browser` permission kind with a domain allow-list.
* **Computer use:** screenshots plus input events behind an explicit per-app approval.
* **`vmax daemon`:** cron-like scheduled jobs and watch triggers (file changes, CI status, a webhook) that run headless sessions and send notifications to Slack, email or desktop.
* PDF/DOCX reading in `Read`, MCP OAuth, replacing `chrono` with `jiff`, a native Windows sandbox (Job Objects), and a plugin marketplace (`vmax plugin install <git-url>` with pinned hashes).

## Native Windows sandbox
* Shell commands, checks and language servers run under a restricted, low-integrity token with a per-project SID, inside a Job Object (`security/sandbox_windows.rs`), tested on a real Windows machine in CI.
* Next: Windows release archives and an installer (`install.ps1`), so native Windows no longer needs a build from source; hooks, `daemon`, `eval` and `cloud` without a POSIX shell.

## Phase 3: platform and surfaces
* **`vmax serve`:** a JSON-RPC-over-WebSocket/stdio app server exposing `session.create/resume`, `turn.start/interrupt`, an event stream and approval requests. This is the single integration point for:
  * a VS Code / JetBrains extension (diff review, inline approvals),
  * a desktop app (Tauri) and a web UI,
  * mobile clients (connected to a desktop or cloud runner through a relay).
* **Cloud delegation:** `vmax cloud run "task" --repo …` starts a disposable container (Firecracker / gVisor) holding a fresh clone, runs a headless session in bypass mode with egress allow-listing, and returns a branch or PR plus the transcript. It uses the same core and the same permission engine.
* **Session handoff:** sessions sync to the server, so you can start on desktop and continue on mobile or web (`vmax -r <id>` anywhere). Chat triggers (`@vmax` in Slack, Teams or GitHub) start cloud tasks.
* **Multi-agent orchestration:** agent teams shipped in v0.2. Next: an automatic merge step for teammate worktrees, team templates (e.g. `/team-preset fullstack`), and per-teammate model choice from the board.
* **TypeScript SDK** and an HTTP API.
