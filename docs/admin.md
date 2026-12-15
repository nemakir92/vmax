# Administration: policy, audit, telemetry

## Managed settings

Deploy a JSON policy with your usual tools (MDM, Ansible, Group Policy) to:

| OS | Path |
|---|---|
| Linux | `/etc/vmax/managed-settings.json` |
| macOS | `/Library/Application Support/V-max/managed-settings.json` |
| Windows | `C:\ProgramData\V-max\managed-settings.json` |

Make the file readable by users but writable only by administrators. V-max applies it after user
and project settings, and it can **only make things stricter**. If the file exists but is invalid,
V-max refuses to start rather than ignoring it. `vmax policy` shows the policy in force, and
`vmax doctor` names it. While drafting a policy, test it with
`VMAX_MANAGED_SETTINGS=./policy.json vmax …`. That variable is ignored once a system policy exists.

```json
{
  "message": "Managed by ACME IT — questions: #dev-tools",
  "permissions": {
    "deny": ["Bash(curl:*)", "Bash(scp:*)", "WebFetch"],
    "ask": ["Bash(git push:*)"],
    "disable_bypass": true,
    "managed_allow_only": false,
    "allow": []
  },
  "require_sandbox": true,
  "forbid_sandbox_network": true,
  "allowed_providers": ["corp"],
  "allowed_models": ["corp/claude-*"],
  "providers": { "corp": { "kind": "anthropic", "base_url": "https://llm-gateway.acme.internal", "api_key_env": "ACME_LLM_KEY" } },
  "model": "corp/claude-sonnet-5-5",
  "disable": ["cloud", "browser"],
  "mcp_allowlist": ["github", "jira"],
  "audit": { "enabled": true, "dir": "/var/log/vmax/{user}", "include_inputs": true },
  "telemetry": { "otlp_endpoint": "https://otel.acme.internal:4318", "headers": { "authorization": "Bearer ${ACME_OTEL_TOKEN}" }, "resource": { "org": "acme" } },
  "disable_update_check": true,
  "disable_self_update": false,
  "require_attestation": true
}
```

| Key | Effect |
|---|---|
| `permissions.deny` / `ask` | added to everyone's rules; users can't remove them |
| `permissions.disable_bypass` | refuses bypass mode and `--dangerously-skip-sandbox` |
| `permissions.managed_allow_only` | ignores allow-rules from users, projects and `--allowed-tools`; only `permissions.allow` here applies (interactive approvals still work) |
| `require_sandbox`, `forbid_sandbox_network` | shell commands must run in the OS sandbox, without network |
| `allowed_providers`, `allowed_models` | every model choice is checked (main, small, subagents, `/model`), with globs |
| `providers`, `model` | force a gateway definition and a default model |
| `disable` | any of `browser`, `web`, `mcp`, `hooks`, `cloud`, `daemon`, `eval`, `serve`, `ops`, `image_generation` |
| `mcp_allowlist` | only these MCP servers may start |
| `audit`, `telemetry` | switched on for everyone (see below) |
| `disable_update_check`, `disable_self_update`, `require_attestation` | how updates are handled |

## Audit log

When enabled, each user's sessions append JSON Lines to `audit-YYYY-MM.jsonl` in the audit directory
(default `~/.vmax/audit`, mode 0600). Every record has `ts`, `event`, `session`, `user`, `host`,
`cwd` and `vmax` (version). Events:

- `session_start`, `session_end`;
- `tool_decision`: `tool`, `subject` (path, command or domain, secrets redacted), `decision`
  (`allow`, `deny`, `approved_once`, `approved_always`, `denied_by_user`), `reason`, `mode`, `input`;
- `tool_result`: `is_error`, `ms`, `output_bytes`;
- `model_call`: model and token counts.

Each line carries `prev`, the SHA-256 of the previous line. `vmax audit verify` checks the chain
and reports the first line where something was removed or edited. `vmax audit tail` shows recent
records. For stronger guarantees, ship the files to central storage, or use telemetry.

## Team dashboard

`vmax ops --dir <folder>` turns a folder of people's audit or usage logs into a web page
with spend, activity, errors and safety decisions per person and project. See
[V-max Ops](ops.md#for-a-team).

## OpenTelemetry

With `telemetry.otlp_endpoint`, V-max sends:

- **logs** (`POST {endpoint}/v1/logs`, OTLP/HTTP JSON): the audit records above as log records,
  with attributes prefixed `vmax.`; denials and errors have severity WARN;
- **metrics** (`POST {endpoint}/v1/metrics`, every 30 s and at exit): `vmax.tokens{model,type}`,
  `vmax.cost.usd{model}`, `vmax.tool.calls{tool,result}`, `vmax.tool.decisions{tool,decision}`.

Resource attributes include `service.name=vmax`, `service.version`, `user.name`,
`host.name` and anything in `telemetry.resource`. Header values may reference environment
variables (`${VAR}`). Tool inputs are left out unless `include_inputs` is true.
