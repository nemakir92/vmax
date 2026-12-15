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
| `mcp_servers` | MCP servers (stdio `command`/`args`/`env`, or `url`/`headers`/`oauth`); see [MCP sign-in, resources and prompts](#mcp-sign-in-resources-and-prompts) |
| `checks` | commands run after edits: `{name, command, paths, when: "before_finish"\|"after_edit", timeout_secs}` |
| `lsp`, `lsp_servers`, `lsp_wait_ms` | language servers for diagnostics and the `Lsp` tool |
| `browser` | `path` to Chrome/Chromium/Edge, `allowed_hosts` (private-network hosts the Browser tool may open) |
| `stream` | show replies as they are written (default `true`) |
| `reasoning` | `effort`, `thinking`, `show` and more; see [Reasoning and thinking](reasoning.md) |
| `pricing` | USD per million tokens per model, for the cost display |
| `context_window`, `compact_threshold`, `max_turns`, `max_output_tokens` | context and loop limits |
| `usage_log` | `{enabled, dir, retention_months}`: the local usage log behind `vmax ops` and `/usage` (your settings only; see [V-max Ops](ops.md)) |
| `image_generation` | `{model, size, price_usd}`: turns on the `GenerateImage` tool (e.g. `openai/gpt-image-1`); see [PDFs and images](#pdfs-and-images) |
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

## MCP sign-in, resources and prompts

**Signing in.** HTTP MCP servers that need an account (Linear, Atlassian, Sentry, Notion and
others) use OAuth. Add the server by URL, then sign in once:

```json
"mcp_servers": { "linear": { "url": "https://mcp.linear.app/mcp" } }
```

```
vmax mcp login linear     # opens the browser; --no-browser prints the link instead
vmax mcp list             # servers and whether you are signed in
vmax mcp logout linear
```

V-max finds the server's authorization server (protected-resource and authorization-server
metadata), registers itself as a client when the server allows that, and signs in with PKCE
through a one-time listener on `127.0.0.1`. Access tokens are refreshed automatically. When a
token can no longer be refreshed, the session says which `vmax mcp login` to run.

For a provider without automatic client registration, register an OAuth app with it yourself
(redirect URI `http://127.0.0.1:<port>/callback`) and add:

```json
"oauth": { "client_id": "abc123", "client_secret_env": "LINEAR_CLIENT_SECRET", "callback_port": 8976, "scopes": ["read"] }
```

A server with its own `Authorization` header (for example a personal access token from
`${GITHUB_TOKEN}`) uses that header instead of OAuth.

Tokens are kept like API keys: in the OS keychain, or in `~/.vmax/credentials.json` (mode
`0600`), never in settings. The agent cannot read them, and they are only ever sent to the exact
URL they were issued for. Pointing a server name at another URL does not send its token there.
OAuth endpoints must use HTTPS (plain HTTP only on `127.0.0.1`), and requests to MCP servers do not
follow redirects.

**Resources.** When a server offers resources (documents, files, records), the agent gets two
tools: `ListMcpResources` and `ReadMcpResource`. They are read-only and need no approval, so
`ReadMcpResource` only reads URIs that the server itself listed in this session.

**Prompts.** A server's prompts become slash commands named `/mcp__<server>__<prompt>`, listed
in `/help`, `/mcp` and command completion. Arguments are given by name (`style=formal`) or in
order; the last one takes the rest of the line:

```
/mcp__github__review_pr pr=42 focus on error handling
```

## PDFs and images

**Reading PDFs.** The `Read` tool reads PDFs with every model and provider: it returns the text
page by page, up to 20 pages at a time (`pages: "1-5"` or `"2,4,7-9"` picks pages). Pages with no
text layer, such as scans and pictures, are rendered to images with `pdftoppm` (from
poppler-utils) when it is installed, inside the sandbox, and the model sees them. `@report.pdf`
in a prompt adds the PDF's text directly. The PDF parser is written in Rust and runs inside
V-max; malformed files give an error, not a crash.

**Generating images.** Set an image model to give the agent a `GenerateImage` tool, which saves
a PNG in the project (icons, illustrations, placeholder art, mockups) and shows it to the model:

```json
"image_generation": { "model": "openai/gpt-image-1", "size": "1024x1024", "price_usd": 0.04 }
```

It works with OpenAI and OpenAI-compatible servers that implement `/images/generations`, using
the provider's stored key. Saving the image is an edit, so it asks like other edits (unless
accept-edits mode or an allow rule such as `GenerateImage` says otherwise). `price_usd`, what one
image costs you, is counted in `/usage` and against your budget; without it, images show as calls
with no known price. An untrusted project cannot turn the tool on, and an organisation can switch
it off (`"disable": ["image_generation"]`).

