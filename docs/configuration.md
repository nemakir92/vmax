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
| `sandbox` | `mode` (`auto`\|`required`\|`off`), `network`, `writable_paths`, `readable_paths` (Windows only: extra folders the AppContainer may read, such as toolchains; defaults cover `~/.cargo`, `~/.rustup`, `~/go`, `~/.dotnet`, `~/scoop`, `~/AppData/Local/Programs`, `~/AppData/Roaming/npm` and `~/.gitconfig`) |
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
| `budget` | `{daily_usd, monthly_usd, warn_at}`: your spending limits; a notice at `warn_at` (0.8), a stop before the next request at 100% (your settings only; set with `/usage budget`) |
| `audit` | `{enabled, dir, include_inputs}`: local hash-chained audit log (your settings or policy only) |
| `telemetry` | `{otlp_endpoint, headers, resource, include_inputs}`: OpenTelemetry export (your settings or policy only) |
| `update_check` | daily new-version notice (your settings only) |
| `env.passthrough` | secret-looking environment variables that shell commands may still see |

Environment variables: `VMAX_HOME`, `VMAX_MODEL`, `VMAX_CA_BUNDLE`, `VMAX_NO_KEYCHAIN`,
`VMAX_NO_UPDATE_CHECK`, `VMAX_CLASSIC`, `VMAX_BROWSER`, `VMAX_MANAGED_SETTINGS` (testing only), `VMAX_OPS_TOKEN`,
and provider keys such as `ANTHROPIC_API_KEY`.
