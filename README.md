# ▲ V-max

*Created by [Kiran Nemade](https://github.com/nemakir92).*

A secure, model-agnostic agentic coding harness, written in Rust. You bring the model (Anthropic, OpenAI, or any local or OpenAI-compatible server) and V-max supplies the agent loop, tools, permission system, sandbox, memory and extension points.

It runs as a terminal app, a VS Code extension (through `vmax serve`), scheduled background jobs (`vmax daemon`) and disposable cloud containers (`vmax cloud run`), all on one core library (`vmax-core`) with a surface-neutral event stream.

```
vmax                                   # full-screen interactive session (first run walks you through setup)
vmax "fix the failing auth tests"      # interactive, starting with a prompt
vmax -p "summarise this repo" --output-format json   # headless / CI
cat error.log | vmax -p "explain this crash"         # piped input
```

---

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/nemakir92/vmax/main/install.sh | sh
# or: brew install nemakir92/tap/vmax
vmax                 # first run: pick a provider, paste your key (hidden), choose a model
vmax doctor          # checks providers, sandbox, config
```

The installer picks the prebuilt binary for your OS and CPU (Linux x86_64/arm64, a static musl build that runs on any distro, and macOS Intel/Apple Silicon). It **verifies the SHA-256 checksum** and installs to `~/.local/bin` without sudo. For Windows, use WSL2.

```bash
curl -fsSL .../install.sh | sh -s -- --version v0.1.0      # pin a version
curl -fsSL .../install.sh | sh -s -- --dir /opt/bin         # custom location
curl -fsSL .../install.sh | sh -s -- --uninstall
VMAX_DOWNLOAD_BASE=https://mirror.corp/vmax sh install.sh   # internal mirror (or file:///dir offline)
curl -fsSL .../install.sh | VMAX_VERIFY_ATTESTATION=1 sh   # also verify build provenance (needs gh)
```

Every release is built by GitHub Actions and carries a signed **build-provenance attestation** and a CycloneDX **SBOM**. You can check any downloaded archive with `gh attestation verify vmax-*.tar.gz --repo nemakir92/vmax`; see [Verifying a release](docs/SECURITY.md#verifying-a-release).

Recommended extras: `sudo apt install -y bubblewrap ripgrep git` on Linux (bubblewrap enables the shell sandbox), or `brew install ripgrep` on macOS. To upgrade, run `vmax update` (it downloads the new release, verifies its SHA-256 checksum and swaps the binary in place). Interactive sessions tell you once a day when a new version is out; turn that off with `"update_check": false` in `~/.vmax/settings.json` or `VMAX_NO_UPDATE_CHECK=1`.

**Publishing releases** (maintainers): if you fork, change `nemakir92` in `install.sh`, `crates/vmax-cli/src/update.rs` and this README, then `git tag v0.1.0 && git push origin v0.1.0`. The `release.yml` workflow then builds all four targets, attaches the `.tar.gz` and `.sha256` files and `install.sh` to the GitHub release, and the curl command starts working.

**From source:** `cargo install --path crates/vmax-cli` (Rust 1.91+).

### Behind a corporate proxy or firewall

`vmax doctor` runs a network check against your model provider. V-max honours `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`, and trusts the OS certificate store. If your company inspects TLS (Zscaler, Netskope and similar), add its root CA with `sudo cp corp.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`, or point `VMAX_CA_BUNDLE` (or `SSL_CERT_FILE`) at a PEM file.

## Coming from Ved (or Venus Code)

V-max was called **Ved** in v0.10–v0.12, and **Venus Code** before that. Each rename is a clean
start: V-max does not read the old `~/.ved` or `~/.venus` folder, `VED_*` or `VENUS_*` variables,
`VED.md` or `VENUS.md` files, or stored keys.

* Run `vmax` once to sign in again and choose a model.
* Rename project files when convenient: `git mv .ved .vmax`, `git mv VED.md VMAX.md`.
* Remove the old command and data: `rm ~/.local/bin/ved && rm -rf ~/.ved` (or `venus`). Until
  then, V-max still keeps the agent away from those folders, since they may hold your old API keys.
* In VS Code, uninstall the "Ved" extension and install the V-max one.
* Signed in to a team server with `ved login --server`? Run `vmax login --server <address>`.

## Choose a model

Models are written as `provider/model`.

### API keys

```bash
vmax login              # choose a provider, paste the key (typed hidden), it is checked, then saved
vmax login anthropic    # or name it; for scripts: printf %s "$KEY" | vmax login anthropic
vmax auth               # which keys are available and where from (always masked)
vmax logout [provider]  # remove stored keys
```

Keys go to your **OS keychain** (macOS Keychain, Windows Credential Manager, Linux Secret Service / GNOME Keyring / KWallet). Where no keychain is available (servers, containers, WSL) they go to `~/.vmax/credentials.json`, created with mode `0600`. Keys never go into settings files, the agent can never read the credentials file (hard-blocked for both file tools and shell commands, in every mode, and hidden by the sandbox), and an environment variable such as `ANTHROPIC_API_KEY` always takes precedence over a stored key.

| Provider | Example | Key (env var, or `vmax login`) |
|---|---|---|
| Anthropic | `anthropic/claude-sonnet-5-5` | `ANTHROPIC_API_KEY` |
| OpenAI | `openai/gpt-5` | `OPENAI_API_KEY` |
| OpenRouter | `openrouter/anthropic/claude-opus-5-5` | `OPENROUTER_API_KEY` |
| Ollama (local) | `ollama/qwen2.5-coder:32b` | none |
| LM Studio (local) | `lmstudio/<model>` | none |
| vLLM / llama.cpp / any OpenAI-compatible server | `vllm/<model>` or a custom provider | optional |

```bash
vmax -m ollama/qwen2.5-coder:32b
/model openai/gpt-5          # switch mid-session
```

Add your own endpoint in `~/.vmax/settings.json`:

```json
{ "providers": { "corp": { "kind": "openai", "base_url": "https://llm.internal/v1", "api_key_env": "CORP_LLM_KEY" } },
  "model": "corp/coder-large", "small_model": "corp/coder-small" }
```

`small_model` handles cheap side work: compaction summaries and subagents started with `model: "small"` (or `model: small` in an agent definition). With an Anthropic main model it defaults to `claude-haiku-5-5`; set `"small_model": "none"` to always use the main model. Check model ids against your provider's current list, since they change often. Local models need solid tool-calling support for agentic work.

## Permission modes

| Mode | Reads | File edits | Shell / network / MCP |
|---|---|---|---|
| `default` | auto | ask | ask (read-only commands such as `git status` run automatically) |
| `accept-edits` | auto | auto inside the workspace | ask |
| `plan` | auto | **denied** | read-only commands only; the agent proposes a plan with `ExitPlanMode` |
| `bypass` | auto | auto | auto. **Requires the OS sandbox.** Hard guards still apply. |

Switch modes with `--permission-mode`, `/mode`, or `/plan`. Pre-approve or block specific actions with rules:

```json
{ "permissions": {
    "allow": ["Bash(cargo test:*)", "Bash(npm run lint)", "Edit(src/**)", "WebFetch(domain:docs.rs)", "mcp__github"],
    "ask":   ["Bash(git push:*)"],
    "deny":  ["Read(./secrets/**)", "Bash(curl:*)"] } }
```

When you approve a prompt with **[a]**, the exact rule being added is shown, and it lasts for the rest of the session.

## Security model (summary)

Every tool call passes through these layers. Details are in [docs/SECURITY.md](docs/SECURITY.md).

1. **Hard guards** that no mode or rule can override. They block `rm -rf /`, `curl | sh`, fork bombs, raw disk writes and reverse shells. They also block writes into `.git/`, V-max's own config and trust store, the permission settings files, `~/.ssh` and other credential directories, and shell rc files. Dangerous but legitimate commands (`sudo`, `git push --force`, `rm -r`, `npm publish`, commands that touch `.env` or keys) always need a human, even in bypass mode.
2. **Rules and modes.** Deny beats everything. Compound commands (`a && b | c`) are split, and every part must be allowed. Command substitution (`$(…)`, backticks) can never be pre-approved.
3. **Workspace confinement.** Paths are canonicalised, so `../` traversal and symlink escapes are caught. Access outside the project root asks first.
4. **OS sandbox for shell commands.** bubblewrap on Linux or Seatbelt on macOS gives a read-only root filesystem with only the workspace and build caches writable, a private `/tmp`, no network by default, and `~/.ssh`, `~/.aws` and similar directories hidden. On Windows, a restricted low-integrity token in a Job Object confines files the same way: only the workspace and caches are writable, the user profile and credential folders are unreadable, and the whole process tree is killed when a command ends. It **cannot block the network**, so on Windows network commands rely on the permission rules alone.
5. **Environment scrubbing.** Subprocesses never see your model API keys or other secret-looking variables unless you pass them through.
6. **Secret redaction.** Tool output is scanned for keys, tokens, private keys and connection strings before it reaches the model provider.
7. **Prompt-injection hygiene.** Web and MCP content is wrapped as untrusted data. WebFetch refuses private and metadata IPs (SSRF protection).
8. **Untrusted repositories.** A cloned repo's `.vmax/settings.json` cannot run hooks, start MCP servers, add allow-rules, redirect providers or enable bypass until you trust that exact content (`vmax trust`). Any later change requires trusting it again.
9. **Edit safety.** Files must be read before they are overwritten, and edits are refused if the file changed on disk since it was read. Session files are stored with `0600` permissions.

## Features

| | |
|---|---|
| **Coding tools** | `Read` (incl. images and PDFs), `Write`, `Edit` (exact-match, with diff), `ApplyPatch` (several files in one atomic step, one approval with every diff), `Glob`, `Grep` (ripgrep), `Bash`, `WebFetch`, `TodoWrite` |
| **Code intelligence** | `Lsp` asks the project's language server (rust-analyzer, pyright, typescript-language-server, gopls, clangd, or any you configure) for diagnostics, definitions, references, hover types and symbols. After every edit, compiler errors in the changed files are shown to the agent immediately. `Symbols` is a fast definition index of the repo that needs no language server |
| **Automatic checks** | `checks` in settings run your lint, type-check or test commands after the agent edits matching files; failures go back to the agent, which must fix them before finishing |
| **Reasoning** | One effort setting for every provider: `--effort`, `/effort low…max`, **ultrathink** in a prompt, or the `✻` pill in VS Code. Claude's thinking streams live and collapses to “Thought for Ns” (**ctrl+o** shows it), and it is sent back with later requests so the model keeps its reasoning across tool calls. Also OpenAI `reasoning_effort`, OpenRouter, and reasoning text from DeepSeek, vLLM and Ollama. See [docs/reasoning.md](docs/reasoning.md) |
| **Streaming** | Replies appear as they are written (Anthropic and OpenAI-compatible SSE), with automatic recovery when a connection drops mid-reply |
| **Self-correction** | Errors feed back into the loop. The agent is nudged after the same call fails 3 times, truncated output is continued automatically, and `Stop` hooks can keep the agent working until a check passes (e.g. tests) |
| **Planning & review** | `plan` mode + `ExitPlanMode` approval, `/review`, `/security-review` (always read-only); **`vmax review`** for a branch, and a GitHub Action (`uses: nemakir92/vmax@v0.19.0`) that reviews every pull request with inline comments ([docs](docs/review.md)) |
| **Git & PRs** | `/commit`, `/pr` (via `gh`/`glab`), git safety rules, `/snapshot` |
| **Checkpoints** | Automatic per-prompt file checkpoints. `/checkpoints` and `/rewind N` restore files and conversation. `/snapshot` and `/restore` cover whole-tree git snapshots, including changes made by shell commands |
| **Sessions** | JSONL transcripts. Resume with `-c` (latest) or `-r <id>`, and list them with `vmax sessions` |
| **Context** | Prompt caching (Anthropic cache breakpoints, OpenAI `prompt_cache_key`). Auto-compaction near the limit, measured with the provider's exact token count: old tool output is trimmed first (no model call), and only if that isn't enough are older turns summarised by the small model, keeping the todo list and the files in play. `/compact [focus]` compacts on demand and `/context` shows usage |
| **Memory** | `VMAX.md` / `AGENTS.md` / `CLAUDE.md` instruction files (user, repo, nested directories, `VMAX.local.md`). Persistent memory comes from the `Memory` tool, `# note` lines in the REPL, and `/remember` |
| **Extensibility** | Skills (`SKILL.md`), custom slash commands, subagent definitions, plugins, lifecycle hooks, MCP servers |
| **Agent teams** | `SpawnTeammate` starts long-lived teammates that run **in parallel** with the main agent. They keep their own context and work a **shared task board** (create, claim, dependencies; finishing a task notifies its creator). They talk to each other, to `main` and to you via `SendMessage`. `/agent` lists and switches between agents while they run, and `/team` shows the board |
| **Live steering** | The prompt stays live while agents work. Messages you type are delivered at the agent's next step, and permission requests from any agent are answered at the prompt (`y` / `a` / `n [reason]`) |
| **Subagents** | The `Task` tool runs subagents with fresh context. Several Task calls in one turn run in parallel, and `isolation: "worktree"` gives each one its own git branch |
| **Worktrees** | `vmax -w feature-x` runs a whole session in an isolated worktree |
| **MCP** | stdio and Streamable HTTP servers, exposed as `mcp__server__tool`, with `${ENV}` expansion for secrets; OAuth sign-in (`vmax mcp login <server>`), resources the agent can list and read, and server prompts as `/mcp__server__prompt` commands |
| **Browser** | The `Browser` tool drives headless Chrome, Chromium or Edge to check web UIs, for example your dev server on `localhost`. It opens pages and reads them as text with numbered elements, clicks, types, scrolls, takes **screenshots the model can see**, and reads console errors and failed requests. Each run uses a throwaway profile without your logins, and requests to cloud-metadata and private addresses are blocked. `vmax browser install` downloads Chromium if you have none |
| **Multimodal** | `--image shot.png`, `@screenshot.png` in prompts, **Ctrl+V / Alt+V pastes the clipboard image** in the terminal (Wayland, X11, macOS and the Windows clipboard from WSL) and in VS Code, `/image [message]`, and the agent can `Read` images and PDFs (text by page, scanned pages as images; `@report.pdf` in a prompt); optional `GenerateImage` tool (`"image_generation": {"model": "openai/gpt-image-1"}`) |
| **V-max Ops** | `vmax ops` opens a local web page with spend, sessions, model speed and failures, tool errors, safety decisions and approval waits, filtered by time, person, project and model. It reads a privacy-safe usage log (numbers and names only, never content). Point it at a folder of users' logs for a team view. See [docs/ops.md](docs/ops.md) |
| **Headless / CI** | `-p`, `--output-format text|json|stream-json`, `--allowed-tools`, exit codes, `vmax loop` for monitoring |
| **SDKs** | Rust (`vmax-core` crate) and Python (`python/vmax_sdk`) |

## Checks and language servers

```json
{
  "checks": [
    { "name": "types", "command": "cargo check -q", "paths": ["*.rs"], "when": "after_edit" },
    { "name": "tests", "command": "cargo test -q", "paths": ["*.rs"] },
    { "name": "lint",  "command": "npm run -s lint", "paths": ["web/**"] }
  ],
  "lsp_servers": { "deno": { "command": ["deno", "lsp"], "extensions": ["ts", "tsx"] } }
}
```

* A check runs when the agent edited a file matching `paths` (any edit if empty). `when: "before_finish"` (the default) runs it once, when the agent thinks it is done; `after_edit` runs it after every batch of edits, so keep those fast. A failing check is shown to the agent, which fixes the problem and is checked again, up to 3 rounds.
* Checks and language servers run inside the OS sandbox like the agent's own commands. In a project's `.vmax/settings.json` they count as code execution, so they only apply once you trust the project.
* Language servers are found automatically when installed (`rust-analyzer`, `pyright-langserver`, `basedpyright-langserver`, `pylsp`, `typescript-language-server`, `gopls`, `clangd`). Turn them off with `"lsp": false`; `lsp_wait_ms` (default 3000) is how long to wait for diagnostics after an edit.

## Measuring quality: `vmax eval`

```bash
vmax eval smoke -m anthropic/claude-sonnet-5-5      # built-in suite of 6 small tasks
vmax eval my-suite.json -j 4 --repeat 3             # your own tasks, 3 attempts each
vmax eval my-suite.json --oracle                    # check the suite itself with its reference solutions
vmax eval --swebench lite.jsonl --limit 20 -m openai/gpt-5.5   # SWE-bench predictions
```

Each task runs in a fresh git repo through a headless `vmax` (bypass mode, sandbox on). Hidden test files are added only after the agent finishes, then the task's `check` commands, run in the sandbox, decide pass or fail. Results land in `results.jsonl` and `summary.md`: pass rate, time, cost and tokens per task. A task looks like:

```json
{ "name": "mine", "tasks": [ {
    "id": "fix-parser", "prompt": "The parser drops the last field of a CSV line. Fix it.",
    "repo": "./fixtures/parser",            "setup": ["pip install -e ."],
    "hidden_files": { "test_hidden.py": "…" }, "check": ["python -m pytest -q test_hidden.py"],
    "solution": { "parser.py": "…" },       "timeout_secs": 900 } ] }
```

`--swebench` takes SWE-bench instance rows (JSONL), clones each repository at its base commit, lets the agent fix the issue and writes `predictions.jsonl` for the official harness (`python -m swebench.harness.run_evaluation …`), which grades the patches in its own containers. For **Terminal-Bench 2.0**, `python/vmax_sdk/harbor_agent.py` plugs V-max into the Harbor runner: `harbor run -d terminal-bench@2.0 --agent-import-path vmax_sdk.harbor_agent:VmaxAgent -m anthropic/claude-sonnet-5-5`.

## V-max Server: V-max for your team in the browser

`vmax server` runs V-max for a whole company on one machine of yours. People sign in from a browser
and work as they would in VS Code; each gets a private sandboxed workspace. API keys stay on the
server: sessions reach models through a gateway that adds the organisation's key (or the person's
own, if an admin allows it), enforces monthly budgets and an allowed-model list, and counts spend.
Admins manage people, invites, keys, budgets, permission modes and the policy for every session
from `/admin`, with [V-max Ops](docs/ops.md) built in. People can also hand work to
[background tasks](docs/tasks.md): an agent works on its own branch, in its own copy of the
project, and asks on a task board when it needs them.

```bash
sudo -u vmax vmax server init --data /var/lib/vmax-server --public-url https://vmax.example.com
sudo systemctl enable --now vmax-server     # packaging/server/vmax-server.service
```

Or with a container per person and `docker compose` (sandboxes on an internal network, with no
route to the internet but through the server):

```bash
export VMAX_DATA=/srv/vmax
docker compose -f deploy/docker/compose.yaml run --rm server init --sandbox docker --admin you@example.com
docker compose -f deploy/docker/compose.yaml up -d
```

See [docs/server.md](docs/server.md) for installation, HTTPS, sizing and the security model,
[docs/docker.md](docs/docker.md) for Docker, [docs/tasks.md](docs/tasks.md) for tasks, and
[docs/api.md](docs/api.md) for the API.

**On AWS:** `deploy/aws` sets it all up with Terraform (CloudFront address, "Sign in with Google"
through Cognito, an EC2 server that starts on demand and stops when idle, encrypted secrets,
backups, alarms): see [docs/aws.md](docs/aws.md). People can also use the server's models from
their own terminal with `vmax login --server <address>`, and connect GitHub or GitLab so the
agent works with their own access.

## Editors and other front-ends: `vmax serve`

`vmax serve` is the app server for every surface: `--stdio` for editor extensions, or a WebSocket on `127.0.0.1` that requires the token from `~/.vmax/serve.json` and refuses browser origins you haven't allowed. It speaks JSON-RPC. You can create sessions, send messages and commands, stream events, interrupt agents, and answer approvals, plan reviews and confirmations. The full protocol is in [docs/PROTOCOL.md](docs/PROTOCOL.md).

**VS Code extension** (`editors/vscode`): a V-max panel in the activity bar with streaming replies, tool cards, todo lists and teammates. Approvals show the diff inline and can open it in an editor tab; plan review has the same three choices as the terminal. *Ask about selection* (`Ctrl+Alt+A`) sends the selected code with your question, and the status bar shows cost and context. Install the `.vsix` from the release with *Extensions: Install from VSIX…*, or build it with `cd editors/vscode && npm ci && npm run package`. The extension runs `vmax serve --stdio` in your workspace, so it uses the same settings, keys, sandbox and permission rules as the terminal.

## Background jobs: `vmax daemon`

```bash
vmax daemon add ci-watch --every 30m --prompt "Check CI on my open PRs (gh pr checks) and summarise failures" \
    --allow "Bash(gh pr:*)" --notify-on change --notify-webhook https://hooks.slack.com/services/…
vmax daemon add deps --cron "0 9 * * 1" --mode accept-edits --allow "Bash(npm outdated:*)" \
    --prompt "Update minor dependency versions, run the tests, and summarise" --notify-desktop
vmax daemon list            # schedule, next run, last result
vmax daemon run ci-watch    # run now
vmax daemon logs ci-watch   # recent results
vmax daemon start           # run the scheduler (or: vmax daemon install, for systemd / launchd)
```

Jobs run headless on an interval (`--every 30m|2h|1d`) or a cron line in local time. Nobody is around to approve anything, so jobs are **read-only (plan mode) by default**: anything else needs `--mode` plus `--allow` rules, and the sandbox still applies. Results are logged in `~/.vmax/daemon/runs/`. Notifications can go to a Slack, Discord or Teams webhook, to a desktop notification, or to any command (which gets `VMAX_JOB`, `VMAX_STATUS` and `VMAX_RESULT`), and can fire `always`, on `failure`, or on `change` (when the result differs from the last run).

## Cloud delegation: `vmax cloud run`

```bash
vmax cloud run "Upgrade the logging library and fix whatever breaks" --image node:22
vmax cloud run "Add pagination to /api/orders with tests" --pr     # push + open a pull request
```

The task runs in a disposable Docker or Podman container (local, or remote via `DOCKER_HOST`) with a fresh clone of your repository. That clone has your HEAD plus uncommitted tracked changes. The agent works there in bypass mode; the container is the sandbox. Its work comes back as the branch `vmax/cloud-<id>` in your repository, optionally pushed as a pull request through `gh`. The transcript and result are saved in `~/.vmax/cloud/<id>/`.

**Your API keys never enter the container.** Model calls go through a proxy on your machine that accepts only a per-run token, allows only the provider's completion endpoint, adds your real key on the way out and stops after `--max-requests` calls. Use an image that has git and your project's toolchain (the default is `buildpack-deps:bookworm`). On macOS, pass `--vmax-binary` with a Linux build from the release.

## Agent teams

For large work that splits into parallel workstreams, ask for a team, for example "use a team: one teammate on the API, one on the UI, one writing tests". The main agent becomes the **lead**:

```
main ── SpawnTeammate ──► backend  (own context, optional own git worktree)
     ── SpawnTeammate ──► frontend
     ── TeamTaskCreate ─► board: #1 API (backend) · #2 UI (frontend, after #1) · #3 tests
backend: TeamTaskClaim #1 … TeamTaskUpdate #1 done ──► main is notified, #2 unblocks
backend ── SendMessage ──► frontend: "endpoint is GET /api/items, returns {id,name}"
```

* Teammates run concurrently, keep their context between turns, and pick up board tasks when idle. Mail sent to a busy agent arrives at its next step.
* The lead is woken automatically by messages and task completions, so it doesn't poll. A loop guard pauses it after 25 teammate-triggered turns without your input.
* In headless mode (`-p`) the run continues until the team is quiet. If teammates go idle with tasks unfinished, the lead gets a one-time "stalled" report and decides what to do.
* Teammates inherit the permission mode, sandbox, hooks and rules. With `isolation: "worktree"` each one edits on its own branch.
* `/agent` lists every agent (lead, teammates, subagents) with status, tokens and current activity. `/agent backend` replays its recent work and routes your messages to it. `/msg <name> <text>` sends one message, and `/stop <name|all>` stops teammates.
* A team uses more tokens than one agent, so use it for genuinely parallel work and use `Task` for quick lookups. The default cap is 6 teammates.

## The interactive interface

`vmax` opens a full-screen interface: a scrolling transcript with rendered markdown and syntax-highlighted code, tool calls with collapsible output, coloured diffs, a live todo list, and a multi-line input box. Approvals appear in place of the input box with a **diff preview of the exact change**: `y` allow once, `a` always allow (for this session), `n` deny and type what the agent should do instead. Plans in plan mode are approved the same way.

The status line shows the model, how full the context window is, **session cost in USD** (and today's spend across all sessions, with your daily budget), git branch, permission mode, sandbox state and how many teammates are busy. `/cost` breaks the cost down per agent and model; `/usage` covers everything on this computer (see [Usage and budgets](#usage-and-budgets)). Prices are built in for current Claude and GPT models and can be set for any model with `"pricing": {"corp/coder-large": {"input": 1.0, "output": 3.0}}` (USD per million tokens). Local models cost nothing.

| Keys | |
|---|---|
| `enter` · `alt+enter` / `shift+enter` / `ctrl+j` / trailing `\` | send · new line |
| `esc` | interrupt the agent (keep typing to redirect it) |
| `ctrl+c` | clear input → interrupt → press twice to quit; `ctrl+d` quits |
| `↑` `↓` | input history (multi-line aware), command completion |
| `pgup` `pgdn` / mouse wheel | scroll; hold `shift` to select text, or `/mouse` to turn capture off |
| `ctrl+o` · `ctrl+l` · `tab` | expand tool output · redraw · complete a `/command` |

`vmax --classic` (or `VMAX_CLASSIC=1`) keeps the line-based prompt; it is also used automatically when the terminal can't host the full-screen view.

## Usage and budgets

`/usage` adds up every model call on this computer from the local usage log (`~/.vmax/usage`, numbers only, never prompts):

* **Overview**: this session, today, the last 7 days and this month; a bar per day; a **month-end forecast** at the current pace; how much of your prompts came from the **cache** and what that saved; the **most expensive sessions** (with their first message) and the top models and projects.
* **Any period**: `/usage 30d`, `week`, `month`, `last-month`, `2026-11`, `yesterday`, `all`.
* **Your budget**: `/usage budget daily 5` and/or `/usage budget monthly 100` (saved to `~/.vmax/settings.json`). You get a notice at 80% (`/usage budget warn 70` to change it); at 100% the agent stops before its next request (teammates and subagents too) until you run `/usage budget allow` for the rest of the day / month, or raise the limit. `/usage budget off` removes it. Only your own settings can set a budget, never a repository's.
* **Team server**: signed in with `vmax login --server`, `/usage` also shows your monthly budget there, and **`/usage team`** shows everyone's spend and the top models (administrators only).
* **From a shell**: `vmax usage [period]`, `vmax usage month --json` for scripts, `vmax usage 30d --csv > usage.csv` (one line per call) for spreadsheets.
* **Model router**: `"router"` in `~/.vmax/settings.json` sends matching prompts to a cheaper model (`{"keywords": ["explain"], "model": "small"}`), falls back to other models when one is overloaded or down (`"fallbacks": ["openai/gpt-5"]`), and switches to a cheaper model at a budget warning (`"on_budget_warning": "small"`). `/router` shows what is in effect; see [docs/configuration.md](docs/configuration.md#model-router).

## Interactive commands

```
/agent  /agent <name>  /team  /msg <name> <text>  /stop <name|all>      y / a / n → answer approvals
/help  /status  /copy  /model [p/m]  /router  /mode [m]  /plan  /review  /security-review  /init  /commit  /pr
/compact [focus]  /context  /cost  /usage  /checkpoints  /rewind <n>  /snapshot  /snapshots  /restore <ref>
/memory  /remember <fact>  /todos  /skills  /agents  /commands  /mcp  /permissions  /allow <rule>
/sessions  /clear  /exit        # <note> → memory     @file / @image.png → attach     ctrl+c → interrupt
```

## Configuration and extension layout

```
~/.vmax/
  settings.json          user settings (trusted)
  VMAX.md  memory.md   global instructions / memory
  skills/<name>/SKILL.md commands/*.md  agents/*.md
  plugins/<plugin>/      {skills,commands,agents}/ hooks.json mcp.json   (add DISABLED file to switch off)
  trust.json             trusted project settings (by content hash)
  projects/<project>/    sessions/*.jsonl  checkpoints/  memory.md
<repo>/
  VMAX.md | AGENTS.md | CLAUDE.md        instructions (nested dirs supported)
  .vmax/settings.json                    project settings (needs trust for risky keys)
  .vmax/settings.local.json              personal, git-ignored
  .vmax/{skills,commands,agents}/        also read from .claude/ for compatibility
```

See [`examples/`](examples) for a full `settings.example.json`, hook scripts, a skill, a command, a reviewer subagent, a plugin, and GitHub Actions / GitLab CI pipelines.

### Hooks

Hooks are deterministic shell commands that receive JSON on stdin. Exit code `2` blocks the action and feeds stderr back to the model.

```json
"hooks": {
  "PreToolUse":  [{ "matcher": "Bash", "hooks": [{ "command": "./scripts/vet-command.sh" }] }],
  "PostToolUse": [{ "matcher": "Write|Edit", "hooks": [{ "command": "cargo fmt --all" }] }],
  "Stop":        [{ "hooks": [{ "command": "cargo test -q 2>&1 | tail -20 >&2 || exit 2" }] }]
}
```

Events: `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`, `SubagentStop`, `PreCompact`.

## Teams and organisations

Administrators can deploy a **managed policy** (`/etc/vmax/managed-settings.json`, or the macOS / Windows equivalent) that users and projects cannot loosen. It can add deny and ask rules, forbid bypass mode, require the sandbox, restrict providers and models, disable features (browser, cloud, MCP and others), allow-list MCP servers, and control updates. Example: [`examples/managed-settings.example.json`](examples/managed-settings.example.json).

* **Audit log**: hash-chained JSON Lines recording every tool decision, tool result and model call. `vmax audit verify` detects edits and deletions, and `vmax audit tail` shows recent records.
* **OpenTelemetry**: the same events as OTLP logs, plus token, cost and tool metrics, sent to any collector.
* `vmax policy` shows what is in force.
* **Team dashboard**: `vmax ops --dir /var/log/vmax` shows spend, activity, errors and safety decisions per person and project.

Full guide: [docs/admin.md](docs/admin.md). The documentation is also published as a website from `docs/` (mdBook).

## Headless & CI

```bash
vmax -p "Review this PR for bugs" --permission-mode plan --output-format json
vmax -p "Fix lint errors" --permission-mode accept-edits --allowed-tools "Bash(npm run lint:*)" --max-turns 30
vmax loop --every 900 "Check CI status of my open PRs and summarise failures"
```

Headless runs never prompt: anything that would ask is denied unless a rule allows it. JSON results include `usage` and `total_cost_usd`; `--output-format stream-json --include-partial-messages` adds `text_delta` events while replies are written. Ready-made pipelines live in `examples/ci/`, including an **`@vmax` mention trigger** for issues and PRs.

## Python SDK

```python
from vmax_sdk import query, run_sync, VmaxOptions
r = run_sync("Add input validation to api/users.py",
             VmaxOptions(model="anthropic/claude-sonnet-5-5", permission_mode="accept-edits",
                           allowed_tools=["Bash(pytest:*)"]))
print(r.result, r.usage)
```

`query()` is an async generator of events (`session_start`, `assistant_text`, `tool_start`, `tool_end`, `permission_denied`, `notice`, `compacted`, `usage`, `agent_status`, `team_message`, `task_updated`, `done`, `result`). Every event carries the `agent` it came from.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Release notes are in [CHANGELOG.md](CHANGELOG.md).

## Development

```bash
cargo build && cargo test                         # unit tests (security, checkpoints, providers…)
python3 -m unittest discover python/tests -v      # end-to-end + SDK tests (mock model, no API key)
VMAX_MOCK_SCRIPT=script.json vmax -m mock/x   # drive the agent with a scripted mock model
python3 -m venv build/venv && build/venv/bin/pip install -r web/requirements.txt
build/venv/bin/python web/build.py --preview   # the website, on :8000
```

The website (landing page from `web/`, docs from `docs/` with Material for MkDocs) is hosted on
AWS from `deploy/site`; see [its README](deploy/site/README.md).

```
crates/vmax-core/src/
  agent.rs        the loop: model → permission → hooks → tool → redaction → repeat
  runtime.rs      assembles an Agent (settings, MCP, sessions, subagent factory)
  providers/      anthropic.rs, openai.rs (all OpenAI-compatible servers), mock.rs
  security/       permissions.rs, commands.rs, paths.rs, sandbox.rs, secrets.rs
  team.rs         agent teams: task board, mailboxes, actors, headless driver
  tools/          fs.rs, bash.rs, web.rs, meta.rs (Todo, Skill, Memory, ExitPlanMode, Task, MCP), team.rs
  session.rs checkpoint.rs compaction.rs hooks.rs mcp.rs worktree.rs extensions.rs instructions.rs prompt.rs
crates/vmax-cli/src/   main.rs (args, headless, doctor/trust/sessions/loop), repl.rs, term.rs
python/                  vmax_sdk/, tests/, examples/echo_mcp_server.py
```

Roadmap and capability status: [docs/ROADMAP.md](docs/ROADMAP.md).

## Licence

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Releases up to 0.19.0 were published under MIT.
