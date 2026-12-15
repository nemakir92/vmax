# Configuration reference

Settings are JSON, merged in this order (later wins, except where noted):

1. built-in defaults
2. `~/.vmax/settings.json`: your settings
3. `<project>/.vmax/settings.json` and `settings.local.json`. Anything that can run code
   (hooks, MCP servers, checks, language servers, allow-rules, providers, browser settings) applies
   only after you trust the project (`vmax trust`).
4. the organisation's **managed settings**, which can only tighten. See [Administration](admin.md).

| Key | Meaning |
|---|---|
| `model`, `small_model` | `provider/model`; the small model handles compaction and `model: small` subagents (`"none"` disables it) |
| `providers` | extra or overriding endpoints: `{kind: "anthropic"\|"openai", base_url, api_key_env, extra_headers}` |
| `permissions` | `mode`, `allow`, `ask`, `deny` rules (e.g. `Bash(npm test:*)`, `Edit(src/**)`, `WebFetch(domain:docs.rs)`), `additional_directories` |
| `sandbox` | `mode` (`auto`\|`required`\|`off`), `network`, `writable_paths`, `readable_paths` (Windows only: extra folders the sandbox may read, such as toolchains; defaults cover `~/.cargo`, `~/.rustup`, `~/go`, `~/.dotnet`, `~/scoop`, `~/AppData/Local/Programs`, `~/AppData/Roaming/npm` and `~/.gitconfig`) |
| `hooks` | lifecycle hooks: `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`, `SubagentStop`, `PreCompact` |
| `mcp_servers` | MCP servers (stdio `command`/`args`/`env`, or `url`/`headers`) |
| `checks` | commands run after edits: `{name, command, paths, when: "before_finish"\|"after_edit", timeout_secs}` |
| `lsp`, `lsp_servers`, `lsp_wait_ms` | language servers for diagnostics and the `Lsp` tool |
| `browser` | `path` to Chrome/Chromium/Edge, `allowed_hosts` (private-network hosts the Browser tool may open) |
| `stream` | show replies as they are written (default `true`) |
| `reasoning` | `effort`, `thinking`, `show` and more; see [Reasoning and thinking](reasoning.md) |
| `pricing` | USD per million tokens per model, for the cost display |
| `context_window`, `compact_threshold`, `max_turns`, `max_output_tokens` | context and loop limits |
| `usage_log` | `{enabled, dir, retention_months}`: the local usage log behind `vmax ops` and `/usage` (your settings only; see [V-max Ops](ops.md)) |
| `router` | `{rules, fallbacks, on_budget_warning}`: pick a model per prompt, fall back when a model is down, switch to a cheaper model at a budget warning (your settings or a trusted project; see [Model router](#model-router)) |
| `budget` | `{daily_usd, monthly_usd, warn_at}`: your spending limits; a notice at `warn_at` (0.8), a stop before the next request at 100% (your settings only; set with `/usage budget`) |
| `audit` | `{enabled, dir, include_inputs}`: local hash-chained audit log (your settings or policy only) |
| `telemetry` | `{otlp_endpoint, headers, resource, include_inputs}`: OpenTelemetry export (your settings or policy only) |
| `update_check` | daily new-version notice (your settings only) |
| `env.passthrough` | secret-looking environment variables that shell commands may still see |

Environment variables: `VMAX_HOME`, `VMAX_MODEL`, `VMAX_CA_BUNDLE`, `VMAX_NO_KEYCHAIN`,
`VMAX_NO_UPDATE_CHECK`, `VMAX_CLASSIC`, `VMAX_BROWSER`, `VMAX_MANAGED_SETTINGS` (testing only), `VMAX_OPS_TOKEN`,
and provider keys such as `ANTHROPIC_API_KEY`.

## Model router

The router decides which model answers, without you switching by hand. All three parts are
optional; `/router` shows what is in effect.

```json
"router": {
  "rules": [
    { "keywords": ["explain", "summarize", "what is"], "model": "small" },
    { "images": true, "model": "anthropic/claude-sonnet-5-5" },
    { "max_chars": 40, "model": "small" }
  ],
  "fallbacks": ["openai/gpt-5", "openrouter/qwen/qwen3-coder"],
  "on_budget_warning": "small"
}
```

- **rules**: checked for each prompt you send to the main agent; the first rule whose
  conditions all hold picks the model for that prompt. `keywords` match whole words or phrases,
  case-insensitively; `max_chars` matches short prompts; `images` matches prompts with (or
  without) attached images. Prompts no rule matches use `model`. Subagents and teammates keep
  the model their definition gives them.
- **fallbacks**: when a request still fails after its own retries because the model is
  overloaded, rate limited, down (HTTP 408, 409, 429, 5xx) or unreachable, the next fallback
  answers instead, for the rest of that prompt. Bad requests (400), key problems (401/403) and
  refusals do not fall back: another model would fail the same way, or the key needs fixing.
- **on_budget_warning**: once your daily or monthly budget reaches `warn_at`, the session
  switches to this model until it ends.

`"small"` and `"main"` stand for `small_model` and `model`. Each switch is announced as a notice,
logged with the model that was actually used, and priced at that model's rate in `/usage`. Every
routed model must pass the organisation's model allow-list, and an untrusted project cannot set
`router` (fallbacks could send your prompts to another provider).
