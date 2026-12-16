# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org); before 1.0, minor
versions may change behaviour.

## 0.24.1
- Fix: `vmax` builds on Windows again. The Docker sandbox added in 0.23.0 used Unix-only calls
  (account ids, root check, handing folders to the sandbox account) without guarding them; on
  Windows they now do nothing.

## 0.24.0
**V-max Server: background tasks and the task board (Project K, step 5)**
- Tasks: an agent works on its own, in its own copy of a project (a Git worktree in
  `.vmax-tasks/` of the person's workspace) on a new branch `vmax/task-…`, in a sandbox of its own
  with the person's limits, budget and policy. Their own checkout and sessions aren't touched.
  When the agent finishes, what it left uncommitted is committed on the branch. See
  [docs/tasks.md](docs/tasks.md).
- The task board (`/tasks`, linked from the web app): Waiting for you, Running, Queued, Done,
  Stopped or failed. Answer approvals and plans on the card, follow up (the task runs again in the
  same copy and conversation), read what it did, see the diff, stop it, remove it with or without
  its branch. Live updates as it works.
- Tasks in API v1: `POST /projects/{id}/tasks`, `GET /tasks`, `GET /tasks/{id}`, `/log`,
  `/events` (server-sent events), `/diff`, `POST /tasks/{id}/messages`, `/approvals/{request}`,
  `/cancel`, `DELETE /tasks/{id}`. Teammates read tasks in projects shared with them; only the
  author changes one; admins can stop any.
- A scheduler runs queued tasks when there is room: `tasks.max_parallel` (4), `max_minutes` (60)
  and `input_wait_minutes` (60) in `server.json`; `vmax server org limits <slug> --tasks N` limits
  an organisation (2 by default in the saas profile). After a restart, tasks that were running are
  marked stopped; a message continues them.
- Git for tasks runs inside the person's sandbox (`vmax task-git`), never in the server, since a
  repository's settings can make Git run commands.
- Storage: schema 4 adds `tasks` (row-level security on Postgres). Upgrades run by themselves.
- Disabling a member stops their running tasks.

## 0.23.0
**V-max Server: Docker sandboxes, docker compose, the saas profile (Project K, step 4)**
- A runner interface (`server/sandbox.rs`) with three backends: bubblewrap, Docker and none
  (development). Kubernetes and microVMs plug into the same interface later.
- The Docker driver (`sandbox.driver = "docker"`) runs each person in a container of their own:
  all capabilities dropped, read-only root, no privilege escalation, memory, process and CPU
  limits, only their two folders mounted, running as an ordinary account. Containers sit on an
  internal network with traffic between them off, so they reach neither the internet nor each
  other, only the server's gateway and proxies: the internet allowlist is enforced by the network.
  The server creates that network, refuses an unsafe one, and removes containers a crash left.
- Install with `docker compose` (`deploy/docker/compose.yaml`), optionally with Postgres. The
  Release workflow publishes `ghcr.io/nemakir92/vmax-server` and `vmax-runner` images for amd64
  and arm64. `vmax server init --sandbox docker` sets it up. See [docs/docker.md](docs/docker.md).
- `"profile": "saas"`: requires Postgres, Docker sandboxes and https, and limits each
  organisation to 5 running sandboxes unless set otherwise. `vmax server org limits <slug>
  --sandboxes N --budget USD` sets limits an organisation's admins see but can't change.
- Each organisation's policy file is its own (`runtime/policy-<org>.json`); before, one file was
  rewritten by every organisation's sandbox start.

## 0.22.0
**V-max Server: API v1 (Project K, step 3)**
- `/api/v1`: projects, agent sessions (start, message, interrupt, approve), live events as
  server-sent events, usage, and the organisation's administration (members, invites, teams,
  provider keys, policy, audit log). See [docs/api.md](docs/api.md).
- API keys (`vk_…`) for programs: made in Settings → API keys, shown once, with scopes `read`,
  `run` and `admin` and an optional expiry. A key acts as the member who made it and never has
  more rights than their role; disabling them revokes their keys. Keys can't make keys. Admins see
  and revoke every key on the admin page.
- Conventions: errors as `{"error": {"code", "message"}}`; paged lists with `next_cursor`;
  `Idempotency-Key` on session starts; 120 requests a minute per credential with `RateLimit-*`
  headers. The OpenAPI 3.1 description at `/api/v1/openapi.json` is generated from the server's
  route table.
- The web app's projects and conversations, and the admin page's members, invites, teams,
  projects, keys, settings and activity log, now use API v1. The older `/api/...` routes remain
  for this release.

## 0.21.0
**V-max Server: projects, teams, viewers and several organisations (Project K, step 2)**
- Projects are records: every folder in someone's workspace is a project they own, private at
  first. Owners and admins share a project with a team or the whole organisation and record its
  repository; people it is shared with see its conversations. New admin tabs: **Teams** and
  **Projects**. Folders from earlier versions are registered on the first start.
- A **viewer** role: reads what is shared with them, but starts no sandbox, connects no terminal and
  calls no model.
- Several organisations on one server: `vmax server org create <slug> --name … --admin …` and
  `vmax server org list`; `--org <slug>` on `add-user`, `reset-password`, `set-key`,
  `disable-user` and `status`.
- Each organisation has its own data key for provider and Git keys, encrypted with the master key;
  a key copied into another organisation's rows doesn't decrypt. Existing keys move over on the
  first start.
- A cross-tenant test suite: every endpoint that takes an id, called with another organisation's
  ids, answers exactly as for an id that doesn't exist and changes nothing. It runs on SQLite and
  Postgres.

## 0.20.0
**V-max Server: organisations and Postgres (Project K, step 1)**
- Every record on a V-max Server now belongs to an organisation, and the storage layer won't run a
  query on an organisation's records without proof that the caller belongs to it. Settings that
  were server-wide (policy, default and allowed models, budgets, internet access) are now the
  organisation's. The first admin is the organisation's owner. Admins rename the organisation in
  Settings; its name shows at the top of the admin page and in `vmax server status`.
- Postgres as an alternative to SQLite: set `"database": "postgres://…"` in `server.json` or
  `VMAX_SERVER_DATABASE_URL`. Tables are created and migrated on start-up, TLS is verified
  (`sslrootcert=` for a private CA), and row-level security checks the organisation of every row
  a second time. See [docs/server.md](docs/server.md#database).
- Upgrading needs no steps: on first start the server copies `vmax.db` to `vmax.db.pre-k` and moves
  everything into one organisation in a single transaction. People stay signed in, in browsers
  and terminals.
- Fix: an admin could stop a running session by account id without that account being checked.

**Licence: Apache-2.0**
- V-max is now licensed under the Apache License 2.0 (was MIT), which adds an explicit patent
  licence from contributors. Releases up to and including 0.19.0 remain available under MIT. A
  `NOTICE` file names the copyright holders.

## 0.19.0
**Pull request review bot**
- `vmax review` reviews this branch against its base (origin's default branch, or `--base`) in
  plan mode and reports findings with file, line, severity and a suggested fix. `--json` gives
  machine-readable output, `--fail-on high|medium|low` sets a failing exit status for CI, and
  `--focus` says what to look at closely.
- `--github` posts the result as a GitHub pull-request review: a summary, an inline comment on
  each finding in the changed lines, and the other findings in the summary. Re-runs do not repeat
  findings already on the pull request. The agent never has the GitHub token; V-max posts after
  it has finished. `GITHUB_API_URL` supports GitHub Enterprise Server.
- A GitHub Action in this repository (`uses: nemakir92/vmax@v0.19.0`) installs V-max and reviews
  every pull request. It skips fork pull requests, which get no secrets, with a notice. See
  [docs/review.md](docs/review.md).

## 0.18.0
**PDFs and image generation**
- `Read` reads PDFs with any model: text page by page, up to 20 pages at a time (`pages: "1-5"`).
  Scanned pages are rendered to images with `pdftoppm` (inside the sandbox) when poppler-utils
  is installed. `@report.pdf` in a prompt adds the PDF's text. The parser is pure Rust; broken
  PDFs give an error instead of crashing.
- New `GenerateImage` tool, on when `image_generation.model` is set (for example
  `openai/gpt-image-1`): saves a PNG in the project and shows it to the model. Saving asks like
  an edit. `image_generation.price_usd` counts each image in `/usage` and against your budget.
  Untrusted projects cannot turn it on, and managed policy can disable it (`image_generation`).

## 0.17.0
**MCP sign-in, resources and prompts**
- HTTP MCP servers that need an account sign in with OAuth: `vmax mcp login <server>` finds the
  authorization server, registers V-max as a client when the server allows it, and signs in
  through the browser with PKCE. Tokens refresh automatically. `vmax mcp list` shows each server
  and whether you are signed in; `vmax mcp logout` forgets the token. Providers without automatic
  registration take an `oauth` block (`client_id`, `client_secret_env`, `callback_port`, `scopes`).
- Tokens are stored like API keys (keychain or `credentials.json`), never shown to the agent, and
  only sent to the exact URL they were issued for. OAuth endpoints must be HTTPS. Requests to MCP
  servers do not follow redirects.
- Resources: servers that offer them give the agent `ListMcpResources` and `ReadMcpResource`
  (read-only, no approval; only URIs the server listed can be read).
- Prompts: each server prompt is a slash command, `/mcp__<server>__<prompt> [args]`, listed in
  `/help`, `/mcp` and completion. `/mcp` also shows resources, prompts and sign-in state.

## 0.16.0
**Model router**
- New `router` setting. `rules` pick the model for each prompt by keywords, prompt length or
  attached images (for example, questions to the small model). `fallbacks` answer when the
  current model is overloaded, rate limited, down or unreachable, in order, for the rest of that
  prompt. `on_budget_warning` switches the session to a cheaper model once a budget warning is
  reached. See [docs/configuration.md](docs/configuration.md#model-router).
- `/router` shows the rules, fallbacks and downshift in effect. Every switch is announced and
  priced at the model that answered.
- Routed models go through the managed model allow-list; untrusted projects cannot set `router`.

**Native Windows sandbox**
- Shell commands, checks and language servers on Windows run with a restricted, low-integrity
  token in a Job Object. Each project gets its own SID that can write only to the workspace and
  the configured caches. Commands cannot read the user profile or credential folders and have
  no clipboard or desktop access. Their whole process tree is killed when the command ends,
  times out or is interrupted. Bypass mode now works on Windows, since a working sandbox exists
  there. **The Windows sandbox does not block the network**; `vmax doctor`, the system prompt
  and a one-time notice say so. See [docs/SECURITY.md](docs/SECURITY.md#os-sandbox-securitysandboxrs).
- New setting `sandbox.readable_paths` (Windows only): extra folders the sandbox may read, such
  as toolchains. Folders on `PATH` are readable automatically.
- On Windows, commands run in PowerShell (`pwsh` 7 when installed, else Windows PowerShell;
  `VMAX_SHELL` can pick `cmd.exe`) instead of a `/bin/sh` that does not exist there, and the
  system prompt tells the model which shell it has.
- A workspace that is (or holds) the home folder, a credential folder or `~/.vmax` is refused
  on Windows, with a message to open a project folder: access granted to a folder reaches
  everything in it, so such a folder is never granted.
- A `windows` CI job tests the sandbox on a real Windows machine.

## 0.15.0
**More from `/usage`**
- Any period: `/usage 30d`, `week`, `month`, `last-month`, `2026-11`, `yesterday`, `all`, with a
  bar per day (or per month for long periods), the average per day, and the top models, projects
  and sessions.
- A month-end forecast at the current pace, and when it would reach your monthly budget.
- Prompt-cache savings: the share of prompt tokens read from the cache and what that saved, net
  of the extra cost of cache writes.
- The most expensive sessions, with their first message when the session is on this computer.
- **Budgets**: `/usage budget daily <usd>` / `monthly <usd>` / `warn <percent>` / `off` / `allow`.
  A notice at 80%; at 100% every agent of the session stops before its next request until you
  allow it or raise the limit. Saved to `~/.vmax/settings.json`; repositories can't set it.
- `/usage team` (team-server administrators): everyone's spend this month and the top models.
  New endpoint `GET /api/usage/team`, authorised by the gateway token of an administrator.
- `vmax usage [period] [--json | --csv]` from a shell; CSV has one line per model call and keeps
  spreadsheet formulas from running.
- The status line shows today's spend across all sessions next to the session cost, with the
  share of your daily budget (yellow from the warning level, red at 100%).
- Fixed: `/usage` counted prompt tokens twice when part of the prompt came from the cache.

## 0.14.1
- New look for the startup banner: the V-max mark is now a bold ѵ (izhitsa) whose right arm
  kinks into a level flag, and the name is written ѵмαχ, both in the cyan → violet → pink
  gradient. Narrow terminals show a single ѵ. The product is still called V-max and the
  command is still `vmax`.

## 0.14.0
- **`/usage`**: what this session, today, the last 7 days and this month cost, with tokens,
  calls and sessions, a bar per day for the last week, and this month's top models and
  projects. It reads the local usage log (`~/.vmax/usage`, on by default), so it covers every
  session on this computer, not just the open one.
- Signed in to a team server (`vmax login --server`, or the web app's sandboxes)? `/usage` also
  shows your monthly budget there: spent, limit and what's left, counted by the server across
  all your terminals and the web app. New endpoint `GET /api/usage`, authorised by the same
  token as the model gateway.

## 0.13.0
**Ved is now V-max.** A clean break, like the rename from Venus Code: nothing is migrated.
- The command is `vmax` (`vmax login --server`, `vmax server`, `vmax ops`, …); the home folder
  is `~/.vmax`, project files are `.vmax/` and `VMAX.md`, variables are `VMAX_*`, the server
  helper is `vmax-aws`, and the repository is `nemakir92/vmax`.
- V-max still keeps the agent away from `~/.ved`, which may hold your old API keys, and the
  installer points out an old `ved` command. See "Coming from Ved" in the README.
- The AWS deployment now runs regular `vX.Y.Z` releases (`vmax_release_tag_prefix = "v"`).
- `vmax-aws` no longer needs `jq`; the packaged systemd unit no longer blocks sandboxes from
  mounting `/proc`; AWS docs cover terminals and shutting down.

## 0.12.1 (cloud branch)
- AWS sign-in is now a choice: `signin = "cognito"` (the default: accounts you add with
  `ved-aws add-user`, strong passwords, an authenticator app for everyone) or `"google"`
  (Google Workspace, as before). Cognito's managed sign-in pages; AWS provider 6.
- `ved-aws add-user`, `remove-user`, `reset-mfa`, `users`, `relink-accounts`.
- `ved server disable-user` (signs out everywhere, revokes terminals) and `ved server reset-sso`
  (for moving to another sign-in provider).

## 0.12.0 (cloud branch)
**Ved Server on AWS, single sign-on, terminals and Git.** Kept on the `cloud` branch and
released as `cloud-v0.12.0` (a pre-release); `main` is unchanged.
- **Single sign-on** (OpenID Connect): Amazon Cognito with Google Workspace, Google, or any
  provider. PKCE, browser-bound state, nonce and signature checks; allowed email domains (and
  Google's hosted domain); accounts bound to the provider's identity; admins by email; password
  sign-in kept for break-glass admins.
- **`ved login --server <address>`**: approve a terminal in the browser; its model calls then go
  through the server with the company's keys and the person's budget. Tokens last 90 days, are
  listed and revocable in Settings, and `ved logout --server` restores the person's settings.
  Providers gain `credential` (which stored key to use).
- **Git through the server**: people connect GitHub and/or GitLab with their own token
  (verified, encrypted); a Git proxy adds it, so the agent has exactly their access without
  seeing the token. Commits carry their name; pushes are in the activity log.
- **Internet allowlist** for sessions: an HTTPS proxy that allows only listed sites (Git hosts
  and package registries by default; editable), refuses internal and metadata addresses, and
  logs blocks. An nftables rule on the server makes it the only way out.
- **Idle stop** (`idle_stop`) and an admin **Stop server** button; **origin secret** for running
  behind a CDN; per-person **disk limits**; daily database copies; `/metrics`; WebSocket pings.
- **`deploy/aws`**: Terraform for CloudFront (free https address, offline page, web firewall),
  Cognito, one EC2 Graviton server with an encrypted data disk, Secrets Manager, daily
  snapshots and S3 backups, CloudWatch logs and alarms, a budget alert, a private start/stop
  page, and the `ved-aws` helper. See docs/aws.md.
- Behind a proxy, the client address is now the last `X-Forwarded-For` entry.

## 0.11.0
**Ved Server: Ved for your team in the browser** (`ved server`, see docs/server.md).
- Accounts with Argon2id passwords, invite and password links (single use, expiring), admin and
  member roles, sign-in rate limits, HttpOnly/SameSite cookies, CSRF and Origin checks, strict CSP.
- A bubblewrap sandbox per person running `ved serve`, with a private workspace and home, a
  read-only system, the organisation policy mounted read-only, per-person memory and process
  limits (cgroup v2 with systemd `Delegate=yes`), and idle shutdown.
- A model gateway: keys never enter a sandbox. Organisation keys (encrypted at rest with
  AES-256-GCM, or from the server environment) or each person's own keys, chosen per person by an
  admin; monthly budgets; an allowed-model list; a spend ledger counted from provider answers.
- The web app reuses the VS Code chat view: streaming, thinking, approvals with diffs, plan
  review, slash commands, @-mentions, pasted images, model and effort pickers, project folders,
  conversation list with resume, several tabs on one session.
- The admin page: people, invites, roles, keys, budgets, permission modes, allowed models, the
  policy for every session, spend per day and person, running sessions, Ved Ops, an activity log.
- `ved server init | start | add-user | reset-password | set-key | status`; a systemd unit and
  Caddy and nginx examples in `packaging/server/`.
- Ved Ops: the page works under a path and with a signed-in session as well as with a token.

## 0.10.1
**The monitoring page is now Ved Ops.**
- The command is `ved ops` (was `ved monitor`); the page title is "Ved Ops".
- The fixed-token variable is `VED_OPS_TOKEN` (was `VED_MONITOR_TOKEN`). Saved page tokens are
  forgotten, so open the new link that `ved ops` prints.
- Organisation policy: switch it off with `"disable": ["ops"]`. Existing policies that say
  `"monitor"` keep working.
- Docs: `docs/monitoring.md` is now `docs/ops.md`.

## 0.10.0
**Renamed: Venus Code is now Ved.**
- The command is `ved`; the settings folder is `~/.ved`; project files are `.ved/` and `VED.md`;
  environment variables use the `VED_` prefix; the repository is `nemakir92/ved-code`.
- Clean break: Ved does not read `~/.venus`, `VENUS_*` variables, `VENUS.md` or keys stored by
  Venus Code. Run `ved` to sign in again. Compatibility with the earlier name (Vector Code) is gone
  too.
- Ved still keeps the agent away from `~/.venus` and `~/.vector` (hidden in the sandbox, reads and
  writes denied), because they may hold API keys from before the rename.
- The installer points out an old `venus` command if one is still installed.
- Renamed throughout: crates `ved-core` / `ved-code`, Python package `ved_sdk`, VS Code extension
  `ved-code` (commands `ved.*`), Homebrew formula `ved`, release archives `ved-<target>.tar.gz`,
  OpenTelemetry names `ved.*`, worktree branches `ved/<id>`, snapshots `refs/ved/snapshots`.

## 0.9.0
**Monitoring.**
- `venus monitor` opens a local web page: spend, sessions (with running ones), model calls with
  median and 95th-percentile speed and failures by cause, tool calls with error rates and
  timings, safety decisions (allowed, approved, denied, blocked) and approval waits, plus
  people, projects and recent errors. Filters for time range, person, project, surface and model;
  auto-refresh; table views for every chart; light and dark themes.
- `venus monitor --summary [--days N]` prints the same data as JSON.
- Team view: `--dir <folder>` reads many people's audit or usage logs (subfolders searched);
  `--host` and `VENUS_MONITOR_TOKEN` to share it; `--title` names the page.
- New usage log, on by default: `~/.venus/usage/usage-YYYY-MM.jsonl`, mode 0600, kept six months.
  It keeps numbers and names only (models, tokens, cost, timings, tool names, decisions, error
  causes), never prompts, commands, paths, URLs, input or output. Configure with `usage_log`
  (user settings only).
- Audit and OpenTelemetry records gain model-call latency (`ms`), `cost_usd`, cache-write tokens,
  approval wait (`wait_ms`), `surface` and `project`; failed model calls are recorded as
  `model_error` with a cause, and counted in the `venus.model.errors` metric.
- Security: listens on 127.0.0.1 by default; every data request needs a random token (sent in a
  header, never in the URL); Host header check on loopback; strict Content-Security-Policy; GET
  only. Managed policy can turn it off with `"disable": ["monitor"]`.
- `venus doctor` shows where the usage log is.

## 0.8.0
**Reasoning controls.**
- One effort setting for every provider (`none`, `minimal`, `low`, `medium`, `high`, `xhigh`,
  `max`): `--effort`, `/effort`, `"reasoning": {"effort": …}` in settings, the VS Code `✻` pill
  and **Venus: Set Reasoning Effort**, and the **ultrathink** keyword for one request at max.
- Claude 4.6 and later: adaptive thinking with `output_config.effort`; older Claude models: manual
  `budget_tokens`. OpenAI: `reasoning_effort`; OpenRouter: `reasoning`.
- `--thinking auto|on|off`, `/think on|off|auto|show|hide`; hiding thinking asks Claude to omit
  the summary, so replies start sooner.
- The model's thinking streams live (`✻ Thinking…`) and collapses to "Thought for Ns"; ctrl+o in
  the terminal, or a click in VS Code, shows it. Classic mode prints a short excerpt.
- Claude thinking blocks, including redacted ones, are now kept in the conversation and sent back
  unchanged. Earlier versions dropped them, so Claude lost its reasoning between tool calls.
- Reasoning text from OpenAI-compatible servers (`reasoning_content` or `reasoning`) is shown;
  `send_reasoning` on a provider sends it back with tool calls for models that need it.
- Reasoning tokens in `/cost`, `usage` events, the audit log and session status.
- `venus serve`: `session/setReasoning`, `reasoning` in `session/status`, and `thinking_delta` /
  `thinking` events; history includes thinking blocks.

## 0.7.1
**Bug fix.**

### Fixed
- Agent teams: a teammate could miss a stop request that arrived while it was going idle and keep
  waiting, so headless runs paused about 10 seconds at the end and reported that teammate as not
  stopped. Waits now wake within 400 ms, and the change counter is read before the checks.
- Headless and SDK runs now stop all teammates even when a lead turn fails.

## 0.7.0
**Enterprise and open source (Tier 4).**
- Managed settings: a machine-wide policy (`/etc/venus/managed-settings.json`, macOS and Windows
  equivalents) that only tightens. It can force deny/ask rules, disable bypass and
  `--dangerously-skip-sandbox`, require the sandbox, limit providers and models, override providers,
  switch off features (browser, web, mcp, hooks, cloud, daemon, eval, serve), allow-list MCP servers,
  and turn on the audit log, telemetry and attested updates. `venus policy` shows it.
- Audit log: hash-chained JSON Lines of sessions, permission decisions, tool results and model
  usage, with secrets redacted. `venus audit verify` and `venus audit tail` read it.
- OpenTelemetry: OTLP/HTTP export of the audit records as logs, plus token, cost and tool-call metrics.
- Signed releases: GitHub build-provenance and SBOM attestations, a CycloneDX SBOM, and cargo-deny
  in CI. `venus update --verify-attestation` and `VENUS_VERIFY_ATTESTATION=1` for the installer.
- Homebrew formula generated for each release, with optional automatic tap updates.
- Security policy, contributing guide, code of conduct, issue and PR templates, and a docs site.

## 0.6.2
- Browser tool: headless Chrome/Chromium/Edge over DevTools. It reads pages as text with element refs,
  clicks, types, takes screenshots the model sees, and reads console and network errors. Requests are
  filtered (metadata and private addresses blocked) and each run gets a throwaway profile.
- Clipboard image paste in the terminal (Ctrl+V / Alt+V, `/image`), including the Windows clipboard from WSL.

## 0.6.1
- VS Code extension rebuilt: in-panel sign-in, native side-by-side diff review with Accept/Reject,
  editor context, `@` file mentions, slash menu, mode and model pickers, history, tabs and image paste.

## 0.6.0
- `venus serve` (JSON-RPC over stdio and authenticated WebSocket), the VS Code extension,
  `venus daemon` (scheduled jobs and notifications), and `venus cloud run` (disposable containers with
  a key-injecting proxy, results returned as a branch or PR).

## 0.5.x
- Streaming replies, `ApplyPatch`, automatic checks, LSP tools and diagnostics, the `Symbols` index,
  context tuning, small-model routing, and the `venus eval` harness (SWE-bench, Terminal-Bench adapter).
- 0.5.1: the sandbox resolves symlinked credential directories; added a sandbox self-test.

## 0.4.0
- Full-screen terminal UI, cost and context status line, `venus update`, `venus login` (OS keychain)
  and the first-run setup wizard.

## 0.3.0
- Renamed Vector Code → Venus Code (with automatic migration).

## 0.2.0
- Agent teams: parallel teammates, shared task board and messaging.

## 0.1.0
- First release: agent loop, providers, tools, permission modes, OS sandbox, hooks, MCP, subagents,
  worktrees, checkpoints, memory, headless mode and the Python SDK.
